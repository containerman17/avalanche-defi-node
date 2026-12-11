//! The buddy client, protocol v1 (`Config::v1`, `run_v1`: one subscription, `block` and
//! `accepted` events passed on as they come, no chain logic; the consumer keeps the
//! layers and sets the resume height) or v0 (below).
//!
//! The protocol v0 client: one reader thread per buddy that connects,
//! subscribes (`accepted` first, then `blocks` from the resume height, so no
//! accepted height falls between the backfill and the live stream), runs the
//! frames through `Chain`, and reconnects with resume from the last final
//! height. Calls (`buddy_sendRawTransaction`, `buddy_status`) go out from the
//! caller's thread on the writer half.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use alloy_primitives::{hex, B256};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use crate::chain::{Chain, Counts, Ev};
use crate::clock::{mono_ns, wall_ns};
use crate::proto::{parse, Acc, Blk, Msg, RpcError, TxSent};
use crate::ws;

#[derive(Clone)]
pub struct Config {
    pub url: String,
    /// Backfill from this height (None: live only until the first final block).
    pub from: Option<u64>,
    /// No frame for this long = dead connection, reconnect.
    pub idle: Duration,
    /// The idle limit after a subscribe with `from`, until the first block frame: an
    /// old buddy is silent for the whole backward fetch (98 s for 50,000 blocks
    /// measured); a new one sends a progress frame every 1 s.
    pub backfill_idle: Duration,
    pub retry: Duration,
    /// Wait before a new try after a subscribe error (-32000 "no accepted block yet").
    pub sub_retry: Duration,
    /// Events channel size (a full channel blocks the reader: TCP backpressure).
    pub queue: usize,
    /// Protocol v1 (one stream, `Event::Block` + `Event::Accepted`, no `Final`/`Lost`).
    pub v1: bool,
}

impl Config {
    pub fn new(url: &str, from: Option<u64>) -> Config {
        Config {
            url: url.to_string(),
            from,
            idle: Duration::from_secs(30),
            backfill_idle: Duration::from_secs(600),
            retry: Duration::from_millis(500),
            sub_retry: Duration::from_secs(1),
            queue: 4096,
            v1: false,
        }
    }

    /// A protocol v1 client: subscribes from `from` first, after that from the resume
    /// height the consumer sets (`Handle::set_resume`).
    pub fn v1(url: &str, from: Option<u64>) -> Config {
        Config { v1: true, ..Config::new(url, from) }
    }
}

pub enum Event {
    Block(Arc<Blk>),
    Final(Arc<Blk>),
    Lost { height: u64, hash: B256 },
    Accepted(Acc),
    TxSent(TxSent),
    /// Connected and subscribed; `from` is the backfill height asked for.
    Connected { n: u64, from: Option<u64> },
    Disconnected(String),
    SubError(RpcError),
    /// Verification failed (decode, hash, linkage): the reader stopped.
    Fatal(String),
    /// Counters after each frame batch, for monitors (sent at most every 10 s).
    Counts(Counts),
    /// Backfill progress from the buddy (one per progress frame, about 1 per s;
    /// consumers rate-limit their logs).
    Backfill { fetched: u64, total: u64 },
}

type Pending = Mutex<HashMap<u64, mpsc::Sender<std::result::Result<Value, RpcError>>>>;

struct Shared {
    w: Mutex<Option<ws::Writer>>,
    id: AtomicU64,
    pending: Pending,
    /// buddy_txSent waiters by tx hash (send_raw_tx_wait).
    sent: Mutex<HashMap<B256, mpsc::Sender<TxSent>>>,
    stop: AtomicBool,
    /// v1: the `from` of the next subscription (0 = use Config.from)
    resume: AtomicU64,
}

#[derive(Clone)]
pub struct Handle {
    s: Arc<Shared>,
}

impl Handle {
    /// One JSON-RPC call on the current connection.
    pub fn call(&self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.s.id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.s.pending.lock().unwrap().insert(id, tx);
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
        let sent = match &*self.s.w.lock().unwrap() {
            Some(w) => w.text(req.as_bytes()).map_err(|e| anyhow!("{method}: write: {e}")),
            None => Err(anyhow!("{method}: not connected")),
        };
        if let Err(e) = sent {
            self.s.pending.lock().unwrap().remove(&id);
            return Err(e);
        }
        let r = rx.recv_timeout(timeout);
        self.s.pending.lock().unwrap().remove(&id);
        match r {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => bail!("{method}: error {} {}", e.code, e.message),
            Err(_) => bail!("{method}: no reply in {timeout:?}"),
        }
    }

    /// buddy_sendRawTransaction; returns the tx hash. The `buddy_txSent`
    /// notification arrives later as `Event::TxSent`.
    pub fn send_raw_tx(&self, raw: &[u8], node_ids: Option<&[String]>) -> Result<B256> {
        let mut p = vec![json!(format!("0x{}", hex::encode(raw)))];
        if let Some(n) = node_ids {
            p.push(json!({ "nodeIDs": n }));
        }
        let v = self.call("buddy_sendRawTransaction", Value::Array(p), Duration::from_secs(5))?;
        v.as_str().ok_or_else(|| anyhow!("sendRawTransaction result {v}"))?.parse().map_err(|e| anyhow!("tx hash {v}: {e}"))
    }

    /// buddy_sendRawTransaction, then waits for its `buddy_txSent` (the
    /// per-target socket write times `sent_ns`). The waiter is registered
    /// under keccak(raw) before the send, so a notification that comes right
    /// behind the reply is not missed. `Event::TxSent` is still emitted too.
    pub fn send_raw_tx_wait(&self, raw: &[u8], node_ids: Option<&[String]>, timeout: Duration) -> Result<TxSent> {
        let want = alloy_primitives::keccak256(raw);
        let (wtx, wrx) = mpsc::channel();
        self.s.sent.lock().unwrap().insert(want, wtx);
        let r = self.send_raw_tx(raw, node_ids).and_then(|h| {
            if h != want {
                bail!("buddy returned hash {h}, keccak(raw) is {want}");
            }
            wrx.recv_timeout(timeout).map_err(|_| anyhow!("no buddy_txSent for {h} in {timeout:?}"))
        });
        self.s.sent.lock().unwrap().remove(&want);
        r
    }

    pub fn status(&self) -> Result<Value> {
        self.call("buddy_status", json!([]), Duration::from_secs(5))
    }

    /// v1: the height the next (re)subscription starts from (the consumer's last final + 1).
    pub fn set_resume(&self, from: u64) {
        self.s.resume.store(from, Ordering::Relaxed);
    }

    /// v1: drops the connection; the reader reconnects and subscribes from the resume
    /// height (an `Event::Disconnected`, then `Event::Connected`).
    pub fn resubscribe(&self) {
        if let Some(w) = &*self.s.w.lock().unwrap() {
            w.shutdown();
        }
    }

    pub fn connected(&self) -> bool {
        self.s.w.lock().unwrap().is_some()
    }

    /// Stops the reader (it exits at the next frame or idle timeout).
    pub fn stop(&self) {
        self.s.stop.store(true, Ordering::Relaxed);
        if let Some(w) = &*self.s.w.lock().unwrap() {
            w.shutdown();
        }
    }
}

pub fn start(cfg: Config) -> (Handle, Receiver<Event>) {
    let s = Arc::new(Shared { w: Mutex::new(None), id: AtomicU64::new(1 << 32), pending: Mutex::new(HashMap::new()), sent: Mutex::new(HashMap::new()), stop: AtomicBool::new(false), resume: AtomicU64::new(0) });
    let (tx, rx) = mpsc::sync_channel(cfg.queue);
    let h = Handle { s: s.clone() };
    thread::Builder::new().name("buddy-client".into()).spawn(move || if cfg.v1 { run_v1(cfg, s, tx) } else { run(cfg, s, tx) }).unwrap();
    (h, rx)
}

fn run(cfg: Config, s: Arc<Shared>, tx: SyncSender<Event>) {
    let mut chain = Chain::new(cfg.from);
    let mut n = 0u64;
    let mut buf = Vec::with_capacity(1 << 20);
    let mut evs = Vec::new();
    while !s.stop.load(Ordering::Relaxed) {
        let (mut r, w) = match ws::connect(&cfg.url, cfg.idle) {
            Ok(x) => x,
            Err(e) => {
                let _ = tx.send(Event::Disconnected(format!("connect: {e}")));
                thread::sleep(cfg.retry);
                continue;
            }
        };
        n += 1;
        let from = chain.resume_from();
        let sub = |id: u64, p: Value| w.text(json!({"jsonrpc": "2.0", "id": id, "method": "buddy_subscribe", "params": p}).to_string().as_bytes());
        let blocks_params = |f: Option<u64>| match f {
            Some(f) => json!(["blocks", {"from": f}]),
            None => json!(["blocks"]),
        };
        if sub(1, json!(["accepted"])).and_then(|_| sub(2, blocks_params(from))).is_err() {
            thread::sleep(cfg.retry);
            continue;
        }
        *s.w.lock().unwrap() = Some(w.clone());
        let _ = tx.send(Event::Connected { n, from });
        let mut last_counts = mono_ns();
        // long silence allowed until the first block frame of a backfill
        let mut in_backfill = from.is_some();
        let _ = r.set_timeout(Some(if in_backfill { cfg.backfill_idle } else { cfg.idle }));
        let res: Result<()> = (|| loop {
            if s.stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            if let Err(e) = r.read(&mut buf) {
                return Err(anyhow!("io: {e}"));
            }
            let (rx_wall, rx_mono) = (wall_ns(), mono_ns());
            let m = parse(&buf, rx_wall, rx_mono).map_err(|e| anyhow!("fatal: {e:#}"))?;
            match m {
                Msg::Reply { id, result } => {
                    if id == 1 || id == 2 {
                        if let Err(e) = result {
                            // e.g. -32000 "no accepted block yet" right after a buddy start: retry
                            bail!("subscribe {id}: {} {}", e.code, e.message);
                        }
                    } else if let Some(t) = s.pending.lock().unwrap().remove(&id) {
                        let _ = t.send(result);
                    }
                }
                Msg::Block { b, .. } => {
                    if in_backfill {
                        in_backfill = false;
                        let _ = r.set_timeout(Some(cfg.idle));
                    }
                    chain.on_block(b, &mut evs).map_err(|e| anyhow!("fatal: {e:#}"))?
                }
                Msg::Progress { fetched, total, .. } => {
                    let _ = tx.send(Event::Backfill { fetched, total });
                }
                Msg::Accepted { a, .. } => {
                    chain.on_accepted(a.height, a.hash, &mut evs).map_err(|e| anyhow!("fatal: {e:#}"))?;
                    let _ = tx.send(Event::Accepted(a));
                }
                Msg::SubError { err, .. } => {
                    let _ = tx.send(Event::SubError(err));
                    thread::sleep(cfg.retry);
                    let f = chain.resume_from();
                    sub(2, blocks_params(f)).map_err(|e| anyhow!("io: {e}"))?;
                    if f.is_some() {
                        in_backfill = true;
                        let _ = r.set_timeout(Some(cfg.backfill_idle));
                    }
                }
                Msg::TxSent(t) => {
                    if let Some(w) = s.sent.lock().unwrap().remove(&t.hash) {
                        let _ = w.send(t.clone());
                    }
                    let _ = tx.send(Event::TxSent(t));
                }
            }
            for e in evs.drain(..) {
                let e = match e {
                    Ev::Block(b) => Event::Block(b),
                    Ev::Final(b) => Event::Final(b),
                    Ev::Lost { height, hash } => Event::Lost { height, hash },
                };
                if tx.send(e).is_err() {
                    return Ok(()); // receiver gone
                }
            }
            if rx_mono - last_counts > 10_000_000_000 {
                last_counts = rx_mono;
                let _ = tx.send(Event::Counts(chain.n.clone()));
            }
        })();
        *s.w.lock().unwrap() = None;
        w.shutdown();
        s.pending.lock().unwrap().clear();
        match res {
            Ok(()) => return,
            Err(e) if e.to_string().starts_with("fatal: ") => {
                let _ = tx.send(Event::Fatal(e.to_string()));
                return;
            }
            Err(e) => {
                let m = e.to_string();
                let _ = tx.send(Event::Disconnected(m.clone()));
                thread::sleep(if m.starts_with("subscribe ") { cfg.sub_retry } else { cfg.retry });
            }
        }
    }
}

/// The v1 reader: connect, one `buddy_subscribe` from the resume height, every frame
/// passed on in order. `Connected` is sent before the frames of each new subscription,
/// so a consumer that resets on `Connected` never mixes two subscriptions.
fn run_v1(cfg: Config, s: Arc<Shared>, tx: SyncSender<Event>) {
    let mut n = 0u64;
    let mut buf = Vec::with_capacity(1 << 20);
    let from_now = |s: &Shared| match s.resume.load(Ordering::Relaxed) {
        0 => cfg.from,
        r => Some(r),
    };
    while !s.stop.load(Ordering::Relaxed) {
        let (mut r, w) = match ws::connect(&cfg.url, cfg.idle) {
            Ok(x) => x,
            Err(e) => {
                let _ = tx.send(Event::Disconnected(format!("connect: {e}")));
                thread::sleep(cfg.retry);
                continue;
            }
        };
        n += 1;
        let sub = |f: Option<u64>| w.text(json!({"jsonrpc": "2.0", "id": 1, "method": "buddy_subscribe", "params": crate::proto::subscribe_v1(f)}).to_string().as_bytes());
        let from = from_now(&s);
        if sub(from).is_err() {
            thread::sleep(cfg.retry);
            continue;
        }
        *s.w.lock().unwrap() = Some(w.clone());
        let _ = tx.send(Event::Connected { n, from });
        let mut in_backfill = from.is_some();
        let _ = r.set_timeout(Some(if in_backfill { cfg.backfill_idle } else { cfg.idle }));
        let res: Result<()> = (|| loop {
            if s.stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            if let Err(e) = r.read(&mut buf) {
                return Err(anyhow!("io: {e}"));
            }
            let (rx_wall, rx_mono) = (wall_ns(), mono_ns());
            let m = parse(&buf, rx_wall, rx_mono).map_err(|e| anyhow!("fatal: {e:#}"))?;
            let e = match m {
                Msg::Reply { id, result } => {
                    if id == 1 {
                        if let Err(e) = result {
                            bail!("subscribe: {} {}", e.code, e.message);
                        }
                    } else if let Some(t) = s.pending.lock().unwrap().remove(&id) {
                        let _ = t.send(result);
                    }
                    continue;
                }
                Msg::Block { b, .. } => {
                    if in_backfill {
                        in_backfill = false;
                        let _ = r.set_timeout(Some(cfg.idle));
                    }
                    Event::Block(Arc::new(b))
                }
                Msg::Accepted { a, .. } => Event::Accepted(a),
                Msg::Progress { fetched, total, .. } => Event::Backfill { fetched, total },
                Msg::SubError { err, .. } => {
                    // the subscription ended (failed backfill): a new one from the resume height
                    let _ = tx.send(Event::SubError(err));
                    thread::sleep(cfg.retry);
                    let f = from_now(&s);
                    sub(f).map_err(|e| anyhow!("io: {e}"))?;
                    in_backfill = f.is_some();
                    let _ = r.set_timeout(Some(if in_backfill { cfg.backfill_idle } else { cfg.idle }));
                    Event::Connected { n, from: f }
                }
                Msg::TxSent(t) => {
                    if let Some(w) = s.sent.lock().unwrap().remove(&t.hash) {
                        let _ = w.send(t.clone());
                    }
                    Event::TxSent(t)
                }
            };
            if tx.send(e).is_err() {
                return Ok(()); // receiver gone
            }
        })();
        *s.w.lock().unwrap() = None;
        w.shutdown();
        s.pending.lock().unwrap().clear();
        match res {
            Ok(()) => return,
            Err(e) if e.to_string().starts_with("fatal: ") => {
                let _ = tx.send(Event::Fatal(e.to_string()));
                return;
            }
            Err(e) => {
                let m = e.to_string();
                let _ = tx.send(Event::Disconnected(m.clone()));
                thread::sleep(if m.starts_with("subscribe") { cfg.sub_retry } else { cfg.retry });
            }
        }
    }
}
