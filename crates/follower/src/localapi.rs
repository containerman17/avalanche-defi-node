//! The local read API for side processes (P height, validator sets, new heads),
//! the same shape as the Go buddy's `papi`. No `/v0/proposers`, no debug calls.
//!
//! - `GET /v0/pheight` -> `{"pHeight":N}`
//! - `GET /v0/validators?pheight=N` (0 or absent: current) ->
//!   `{"pHeight","totalWeight","validators":[{"nodeID","weight"}]}`, heaviest
//!   first, then node ID bytes
//! - `GET /v0/heads` NDJSON: the cached tip first with `"replay":true`, then
//!   every new tip, `{"heartbeat":true,"nowNs":N}` after 2 s without a line.
//!
//! HTTP/1.1 by hand (std only), one thread per connection, `Connection:
//! close`. The follower thread never answers a question: it swaps an
//! `Arc<PSnap>` after a P height change and hands each new head to the
//! [`Hub`]; both locks are held only for a pointer swap or a queue push
//! ([`Holds`] records the longest hold the follower thread saw).

use pchain::ValidatorSet;
use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The answer body (JSON), or (HTTP status, message).
pub type A = Result<String, (u16, String)>;

const HEARTBEAT: Duration = Duration::from_secs(2);

/// The P-Chain view the socket reads: the accepted height and the sets of
/// the window, each `(first height, set)` (pchain shares one `Arc` per set,
/// so a copy is a few pointers).
#[derive(Debug, Default)]
pub struct PSnap {
    pub height: u64,
    pub oldest: u64,
    pub sets: Vec<(u64, Arc<ValidatorSet>)>,
}

impl PSnap {
    /// The next snapshot if `pc` moved past `self` (heights between are
    /// walked, so a set that changed and changed back is kept).
    pub fn next(&self, pc: &pchain::PChain) -> Option<PSnap> {
        let (h, oldest) = (pc.height(), pc.oldest_height());
        if h == self.height && !self.sets.is_empty() {
            return None;
        }
        let mut sets: Vec<(u64, Arc<ValidatorSet>)> = self.sets.iter().filter(|s| s.0 <= h).cloned().collect();
        let from = if sets.is_empty() { oldest } else { (self.height + 1).max(oldest) };
        for i in from..=h {
            if let Some(s) = pc.validators(i) {
                if sets.last().is_none_or(|l| !Arc::ptr_eq(&l.1, &s)) {
                    sets.push((i, s));
                }
            }
        }
        while sets.len() >= 2 && sets[1].0 <= oldest {
            sets.remove(0);
        }
        Some(PSnap { height: h, oldest, sets })
    }

    pub fn validators(&self, h: u64) -> Option<&ValidatorSet> {
        if h > self.height || h < self.oldest {
            return None;
        }
        let i = self.sets.partition_point(|s| s.0 <= h);
        (i > 0).then(|| &*self.sets[i - 1].1)
    }
}

/// Longest lock hold (wait included) on the follower thread, ns, since the
/// last `take`.
#[derive(Default)]
pub struct Holds {
    pub snap: AtomicU64,
    pub publish: AtomicU64,
    /// whole publish call (lock plus the sends after it)
    pub publish_total: AtomicU64,
    pub n_publish: AtomicU64,
}

impl Holds {
    pub fn take(&self) -> (u64, u64, u64, u64) {
        let r = |a: &AtomicU64| a.swap(0, Ordering::Relaxed);
        (r(&self.snap), r(&self.publish), r(&self.publish_total), r(&self.n_publish))
    }
}

/// One `/v0/heads` reader.
struct Sub {
    tx: SyncSender<Arc<str>>,
    /// set by the reader thread when its stream ends
    gone: std::sync::atomic::AtomicBool,
}

/// What the socket thread shares with the follower thread.
#[derive(Default)]
pub struct Local {
    snap: Mutex<Arc<PSnap>>,
    /// P height of `snap` plus 1 (0: none yet), read without the lock
    snap_h: AtomicU64,
    /// (cached last head line without newline, `/v0/heads` readers)
    heads: Mutex<(Option<Arc<str>>, Vec<Arc<Sub>>)>,
    pub holds: Holds,
}

impl Local {
    /// Follower thread: swap in a new P snapshot when the P height moved
    /// (no lock at all while it did not).
    pub fn refresh(&self, pc: &pchain::PChain) {
        let h = pc.height();
        if self.snap_h.load(Ordering::Relaxed) == h.wrapping_add(1) {
            return;
        }
        let t = Instant::now();
        let cur = self.snap.lock().unwrap().clone();
        let mut hold = t.elapsed().as_nanos() as u64;
        if let Some(n) = cur.next(pc) {
            let n = Arc::new(n);
            let t = Instant::now();
            let old = std::mem::replace(&mut *self.snap.lock().unwrap(), n);
            hold = hold.max(t.elapsed().as_nanos() as u64);
            drop(old);
        }
        self.snap_h.store(h.wrapping_add(1), Ordering::Relaxed);
        self.holds.snap.fetch_max(hold, Ordering::Relaxed);
    }

    /// Follower thread: a new tip (one JSON object, no newline). Under the
    /// lock only the cached line and a copy of the reader list; the sends
    /// (which wake reader threads) run after the unlock.
    pub fn publish(&self, head: String) {
        let head: Arc<str> = head.into();
        let t0 = Instant::now();
        let (old, subs) = {
            let mut g = self.heads.lock().unwrap();
            g.1.retain(|s| !s.gone.load(Ordering::Relaxed));
            (g.0.replace(head.clone()), g.1.clone())
        };
        let hold = t0.elapsed().as_nanos() as u64;
        for s in &subs {
            // a slow reader skips a head (as the Go buddy)
            if let Err(TrySendError::Disconnected(_)) = s.tx.try_send(head.clone()) {
                s.gone.store(true, Ordering::Relaxed);
            }
        }
        drop((old, subs));
        self.holds.publish.fetch_max(hold, Ordering::Relaxed);
        self.holds.publish_total.fetch_max(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.holds.n_publish.fetch_add(1, Ordering::Relaxed);
    }

    pub fn psnap(&self) -> Arc<PSnap> {
        self.snap.lock().unwrap().clone()
    }

    /// The answer to `GET path?query` for the JSON calls (None: not one).
    pub fn answer(&self, path: &str, q: &HashMap<&str, &str>) -> Option<A> {
        let s = self.psnap();
        match path {
            "/v0/pheight" => Some(Ok(format!("{{\"pHeight\":{}}}", s.height))),
            "/v0/validators" => {
                // Go: strconv.ParseUint, an error is 0
                let h = q.get("pheight").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                let h = if h == 0 { s.height } else { h };
                Some(validators_json(&s, h))
            }
            _ => None,
        }
    }
}

/// `/v0/validators` at `h` from a snapshot.
pub fn validators_json(s: &PSnap, h: u64) -> A {
    if h > s.height {
        // the Go buddy's text (pnode)
        return Err((400, format!("height is above the last accepted height: {h} > {}", s.height)));
    }
    let Some(set) = s.validators(h) else { return Err((400, format!("P height {h} is below the window (oldest {})", s.oldest))) };
    let mut idx: Vec<usize> = (0..set.validators.len()).collect();
    // heaviest first, then node ID bytes (Go: ids.NodeID.Compare)
    idx.sort_by(|&a, &b| set.validators[b].1.cmp(&set.validators[a].1).then(set.validators[a].0 .0.cmp(&set.validators[b].0 .0)));
    let mut o = format!("{{\"pHeight\":{h},\"totalWeight\":{},\"validators\":[", set.total);
    for (k, i) in idx.into_iter().enumerate() {
        let (n, w) = &set.validators[i];
        if k > 0 {
            o.push(',');
        }
        o.push_str(&format!("{{\"nodeID\":\"{}\",\"weight\":{w}}}", avanet::NodeId(n.0)));
    }
    o.push_str("]}");
    Ok(o)
}

/// The `/v0/...` routes on any stream (the Unix socket and the node's HTTP port);
/// None for another path.
pub fn v0(method: &str, path: &str, query: &str, w: &mut impl Write, local: &Local) -> Option<std::io::Result<()>> {
    let q: HashMap<&str, &str> = query.split('&').filter_map(|kv| kv.split_once('=')).collect();
    let known = matches!(path, "/v0/pheight" | "/v0/validators" | "/v0/heads");
    if known && method != "GET" {
        return Some(reply(w, Err((405, "Method Not Allowed".into()))));
    }
    if path == "/v0/heads" {
        return Some(heads(w, local));
    }
    local.answer(path, &q).map(|a| reply(w, a))
}

pub fn reply(w: &mut impl Write, a: A) -> std::io::Result<()> {
    let (code, ctype, body) = match a {
        Ok(b) => (200, "application/json", b + "\n"),
        Err((c, m)) => (c, "text/plain; charset=utf-8", m + "\n"),
    };
    let text = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Service Unavailable",
    };
    write!(w, "HTTP/1.1 {code} {text}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())?;
    w.flush()
}

fn heads(w: &mut impl Write, local: &Local) -> std::io::Result<()> {
    let (tx, rx) = sync_channel::<Arc<str>>(64);
    let sub = Arc::new(Sub { tx, gone: Default::default() });
    let last = {
        let mut g = local.heads.lock().unwrap();
        g.1.push(sub.clone());
        g.0.clone()
    };
    let r = stream(w, rx, last);
    sub.gone.store(true, Ordering::Relaxed);
    r
}

fn stream<W: Write>(w: &mut W, rx: std::sync::mpsc::Receiver<Arc<str>>, last: Option<Arc<str>>) -> std::io::Result<()> {
    write!(w, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")?;
    let chunk = |w: &mut W, s: &str| -> std::io::Result<()> {
        write!(w, "{:x}\r\n{s}\n\r\n", s.len() + 1)?;
        w.flush()
    };
    if let Some(l) = last {
        // the cached tip, marked as a replay
        chunk(w, &format!("{},\"replay\":true}}", &l[..l.len() - 1]))?;
    } else {
        w.flush()?;
    }
    loop {
        match rx.recv_timeout(HEARTBEAT) {
            Ok(h) => chunk(w, &h)?,
            Err(RecvTimeoutError::Timeout) => chunk(w, &format!("{{\"heartbeat\":true,\"nowNs\":{}}}", avanet::now_ns()))?,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

/// JSON of one head (buddyapi.Head field names and order). `next` None is
/// Go's nil slice (`null`): the buddy sends it when the parent stamp is 0 or
/// the proposer order fails (P height unknown).
#[allow(clippy::too_many_arguments)]
pub fn head_json(height: u64, hash: &str, block_id: &str, ts_ns: u64, ts_ms: u64, p_height: u64, recv_ns: u64, accepted: bool, next: Option<&[String]>) -> String {
    let next = match next {
        Some(n) => format!("[{}]", n.iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(",")),
        None => "null".into(),
    };
    format!(
        "{{\"height\":{height},\"hash\":\"{hash}\",\"blockID\":\"{block_id}\",\"timestampNs\":{ts_ns},\"timestampMs\":{ts_ms},\"pChainHeight\":{p_height},\"recvNs\":{recv_ns},\"accepted\":{accepted},\"next\":{next}}}"
    )
}
