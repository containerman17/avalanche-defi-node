//! The layered block loop (buddy protocol v1): every `block`
//! event is executed at once on top of its parent into an in-memory layer keyed by block
//! hash (`store::Spec`: the writes and the state root over store + layers), the header
//! root is checked there; `accepted(hash)` writes that block and its unwritten ancestors
//! to the store (the only place that writes it, `Store::apply_block`, in the same order
//! as `run::run`) and drops every layer that does not descend from it.
//!
//! - Head (what the search reads, `Store::set_head`): the layer of the block that arrived
//!   first at the highest height. The hook runs whenever the head changes.
//! - Backfill blocks are final (the buddy backfills accepted blocks only): one whose parent
//!   is the last final and with no layers open is executed and persisted at once, as in
//!   `run::run` (no layer).
//! - Errors with a resubscribe from last final + 1 (all layers dropped first), never a
//!   silent wait: a block whose parent is unknown and not the last final; an accepted hash
//!   never received as a block; no event for `idle` while connected; more than
//!   `max_layers` layers above the last final. Each prints one `STALL` line.
//! - Every height that got two or more blocks prints one `FORK` line when it becomes final.
//! - Start (and restart): only the persisted state exists. The first subscription starts
//!   `seed_back` blocks below the store height: those blocks seed the gas clock and the
//!   block hashes (BLOCKHASH); the block at the store height gives the final hash.

use crate::base::{CodeCache, Hashes, StoreBase};
use crate::run::{gas_log_path, read_gas_log, seed_from, thread_rusage, Check, Tip, STOP};
use crate::writes::{self, Touched};
use alloy_primitives::B256;
use anyhow::{anyhow, bail, ensure, Context, Result};
use buddy::{Blk, Event};
use sae::gastime::GasTime;
use sae::header::CHeader;
use sae::net::Net;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use store::snapshot::SnapHeader;
use store::{hex, BlockWrites, Spec, Store};

/// The event stream (the buddy v1 client, or a script in tests).
pub trait Feed {
    /// The next event; None when `timeout` passed without one.
    fn next(&mut self, timeout: Duration) -> Option<Event>;
    /// The height the next subscription starts from; `force`: resubscribe now.
    fn resume(&mut self, from: u64, force: bool);
    /// The outcome of one block event (the native follower's verify waits for it):
    /// Ok when it was executed and its header root checked (or it was a duplicate),
    /// Err when it was refused, dropped by a stall, or ignored.
    fn verified(&mut self, _hash: B256, _r: std::result::Result<(), String>) {}
}

/// The buddy v1 client as a Feed (started at the first `resume`).
pub struct BuddyFeed {
    url: String,
    c: Option<(buddy::Handle, std::sync::mpsc::Receiver<Event>)>,
    pub idle: Duration,
}

impl BuddyFeed {
    /// `idle`: the socket read limit (as `LCfg::idle`).
    pub fn new(url: &str, idle: Duration) -> BuddyFeed {
        BuddyFeed { url: url.to_string(), c: None, idle }
    }
}

impl Feed for BuddyFeed {
    fn next(&mut self, timeout: Duration) -> Option<Event> {
        match &self.c {
            None => {
                std::thread::sleep(timeout);
                None
            }
            Some((_, rx)) => match rx.recv_timeout(timeout) {
                Ok(e) => Some(e),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                Err(_) => Some(Event::Fatal("buddy client ended".into())),
            },
        }
    }
    fn resume(&mut self, from: u64, force: bool) {
        match &self.c {
            None => {
                let mut c = buddy::Config::v1(&self.url, Some(from));
                c.idle = self.idle;
                self.c = Some(buddy::start(c));
            }
            Some((h, _)) => {
                h.set_resume(from);
                if force {
                    h.resubscribe();
                }
            }
        }
    }
}

pub struct LCfg {
    pub net: Net,
    pub header_roots: bool,
    pub fold_every: u64,
    pub per_block: bool,
    /// no event for this long while connected: a stalled stream (v1 has no heartbeat and
    /// Fuji gaps reach 10 s, so the default is 60 s)
    pub idle: Duration,
    /// the first subscription starts this many blocks below the store height
    pub seed_back: u64,
    /// more layers than this above the last final: a stalled stream
    pub max_layers: usize,
    /// stop when the last final reaches this height (tests, replays)
    pub to: Option<u64>,
    /// a live (not backfill) block that fails to execute or whose header root differs
    /// is refused (one REFUSED line, no layer, `Feed::verified` Err) instead of a hard
    /// stop; the native follower then fails its verify. If the network accepts it
    /// anyway, it comes back as a final backfill block and the hard stop fires then.
    pub soft_verify: bool,
    /// when set, the seed window's block hashes (heights store height - seed_back ..=
    /// store height) go here before the start hook runs: the search's BLOCKHASH map
    pub seed_hashes: Option<Arc<std::sync::Mutex<BTreeMap<u64, B256>>>>,
    /// the speculative block prefetch (`crate::prefetch`; default off)
    pub prefetch: crate::prefetch::Mode,
    /// its runtime choices (mode on)
    pub prefetch_tune: crate::prefetch::Tune,
    /// live (not backfill) blocks run with per-tx change sets, handed to the hook in
    /// `Touched::tx_sets`; default off
    pub record_txs: bool,
    /// called once for every final block (accepted, or backfill such as the catch-up after a
    /// restart), in chain order, right after it is written to the store: never a sibling that
    /// lost; with `record_txs` these blocks carry their per-tx change sets too
    pub on_final: Option<FinalHook>,
}

/// `LCfg::on_final`: the block and its write set + touched lists, as the head hook gets them.
pub type FinalHook = Box<dyn Fn(&sae::header::CBlock, &Arc<Touched>) + Send + Sync>;

impl LCfg {
    pub fn new(net: Net) -> LCfg {
        LCfg { net, header_roots: true, fold_every: 0, per_block: true, idle: Duration::from_secs(60), seed_back: 256, max_layers: 256, to: None, soft_verify: false, seed_hashes: None, prefetch: crate::prefetch::Mode::Off, prefetch_tune: Default::default(), record_txs: false, on_final: None }
    }
}

#[derive(Default, Debug)]
pub struct LReport {
    /// blocks executed (layers and direct), blocks persisted, txs executed
    pub executed: u64,
    pub persisted: u64,
    pub txs: u64,
    pub roots_checked: u64,
    /// heights that got two or more blocks (one FORK line each)
    pub forks: u64,
    /// of those, heights where the first block to arrive was the accepted one
    pub first_won: u64,
    /// layers dropped because a block that is not their ancestor was accepted
    pub lost: u64,
    /// blocks at or below the last final that were not the final one (ignored)
    pub late: u64,
    /// live blocks refused under `soft_verify` (exec error or wrong root)
    pub refused: u64,
    pub stalls: BTreeMap<&'static str, u64>,
    /// heads given to the hook
    pub heads: u64,
    pub resumes: Vec<u64>,
    /// ms: buddy recvNs to executed and root checked (live blocks); accepted (our
    /// receive) to persisted
    pub recv_done_ms: Vec<f64>,
    pub acc_persist_ms: Vec<f64>,
    pub exec_ms: Vec<f64>,
    pub layer_ms: Vec<f64>,
    pub store_ms: Vec<f64>,
}

impl LReport {
    pub fn summary(&self) -> String {
        let f = |name: &str, v: &[f64]| {
            let (a, b, c, d) = crate::run::q(v);
            format!("{name} p50 {a:.3} p99 {b:.3} max {c:.3} mean {d:.3}")
        };
        format!(
            "LAYERS {} executed, {} persisted, {} txs, {} header roots checked, {} forks ({} first won), {} lost, {} late, {} refused, stalls {:?}; ms: {}; {}; {}; {}; {}",
            self.executed,
            self.persisted,
            self.txs,
            self.roots_checked,
            self.forks,
            self.first_won,
            self.lost,
            self.late,
            self.refused,
            self.stalls,
            f("recvNs to executed+root", &self.recv_done_ms),
            f("accepted to persisted", &self.acc_persist_ms),
            f("exec", &self.exec_ms),
            f("layer root", &self.layer_ms),
            f("store apply+root", &self.store_ms)
        )
    }
}

/// What executing one block on its parent gave.
struct Layer {
    b: Arc<Blk>,
    seq: u64,
    w: BlockWrites,
    /// shared with the head hook (`run::Check`): a hook keeps it without a copy
    touched: Arc<Touched>,
    gas: u64,
    /// the gas clock after this block
    clock: GasTime,
    /// highest header-root owner verified on this chain (this block included)
    verified: u64,
    /// the owner this header verified newly: settled in the store before this block's
    /// apply (the order of `run::run`)
    settle: Option<u64>,
    /// None: executed straight on the store and persisted at once (no layer)
    spec: Option<Arc<Spec>>,
    /// the root after this block (layer root, or the store's on a direct persist)
    root: [u8; 32],
}

/// The last final (persisted) block.
struct Fin {
    height: u64,
    hash: B256,
    header: CHeader,
    clock: GasTime,
    verified: u64,
}

enum Stall {
    UnknownParent(String),
    UnknownAccepted(String),
    TooMany(String),
}

struct Loop<'a, 'h> {
    st: &'a RwLock<Store>,
    cfg: &'a LCfg,
    snap: Option<&'a SnapHeader>,
    hook: Option<&'a mut Check<'h>>,
    hashes: Hashes<'a>,
    codes: CodeCache,
    gas_log: std::fs::File,
    fold_file: std::path::PathBuf,
    fold_t: Option<(u64, Instant)>,
    fin: Fin,
    layers: HashMap<B256, Layer>,
    seq: u64,
    /// height -> (hash, arrival seq, our receive wall ns) of every block that arrived above
    /// the last final (FORK lines)
    arrivals: BTreeMap<u64, Vec<(B256, u64, u64)>>,
    /// recent final hashes by height (late duplicates, conflicting accepted)
    finals: BTreeMap<u64, B256>,
    head: B256,
    rep: LReport,
    /// set by on_block when soft_verify refused the block
    refused: Option<String>,
    /// the layer on_block left state only (`finish_root` roots it)
    unrooted: Option<B256>,
    /// the speculative prefetch's queue (`LCfg::prefetch` not off)
    pf: Option<&'a crate::prefetch::Prefetcher>,
}

/// Major page faults of the block thread while executing and building layers (/metrics).
pub static BLOCK_MAJFLT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn short(h: &B256) -> String {
    hex(&h.0)[..16].to_string()
}

fn ms_since(wall_ns: u64) -> f64 {
    (buddy::clock::wall_ns() as f64 - wall_ns as f64) / 1e6
}

/// Runs the layered loop on the store until `cfg.to`, STOP, or a hard error; with
/// `cfg.prefetch` on (shadow or on), the prefetch worker runs beside it.
pub fn run_layers(st: &RwLock<Store>, feed: &mut dyn Feed, cfg: &LCfg, snap: Option<&SnapHeader>, known_hashes: BTreeMap<u64, B256>, hook: Option<&mut Check>) -> Result<LReport> {
    if cfg.prefetch == crate::prefetch::Mode::Off {
        return run_layers_in(st, feed, cfg, snap, known_hashes, hook, None);
    }
    ensure!(!st.read().unwrap().is_firewood(), "Firewood has no flat base pages for --prefetch");
    std::thread::scope(|s| {
        let pf = crate::prefetch::Prefetcher::start(s, st, cfg.net, cfg.prefetch, cfg.prefetch_tune);
        let r = run_layers_in(st, feed, cfg, snap, known_hashes, hook, Some(&pf));
        pf.stop();
        r
    })
}

#[allow(clippy::too_many_arguments)]
fn run_layers_in<'a>(st: &'a RwLock<Store>, feed: &mut dyn Feed, cfg: &'a LCfg, snap: Option<&'a SnapHeader>, known_hashes: BTreeMap<u64, B256>, hook: Option<&mut Check>, pf: Option<&'a crate::prefetch::Prefetcher>) -> Result<LReport> {
    let start = st.read().unwrap().height();
    let checkpoint = st.read().unwrap().firewood_checkpoint();
    let (gas_path, gas, fold_file) = {
        let s = st.read().unwrap();
        (gas_log_path(&s), read_gas_log(&s), s.config().dir.join("FOLD"))
    };
    // seed: blocks from start - seed_back; blocks above start wait until the clock seeds
    let from = start.saturating_sub(cfg.seed_back).max(1);
    feed.resume(from, false);
    let mut headers: BTreeMap<u64, (CHeader, B256, B256)> = BTreeMap::new();
    let mut held: VecDeque<Event> = VecDeque::new();
    let mut connected = false;
    let t0 = Instant::now();
    let (clock, fin_hash) = loop {
        if STOP.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(LReport::default());
        }
        let Some(ev) = feed.next(cfg.idle) else {
            if connected {
                println!("STALL idle: no event for {:?} while seeding at {start}: resubscribe from {from}", cfg.idle);
                feed.resume(from, true);
                connected = false;
            }
            continue;
        };
        match ev {
            Event::Connected { .. } => {
                connected = true;
                held.clear();
            }
            Event::Disconnected(_) => connected = false,
            Event::Fatal(e) => bail!("buddy: {e}"),
            Event::Block(b) if b.height <= start => {
                if b.backfill || ((!checkpoint || b.status == buddy::Status::Accepted) && !headers.contains_key(&b.height)) {
                    headers.insert(b.height, (b.block.header.clone(), b.hash, b.parent));
                }
            }
            e @ (Event::Block(_) | Event::Accepted(_)) => held.push_back(e),
            _ => {}
        }
        let Some((_, hash, _)) = headers.get(&start) else { continue };
        let hash = *hash;
        let mut hs: BTreeMap<u64, CHeader> = headers.iter().map(|(n, x)| (*n, x.0.clone())).collect();
        for e in &held {
            if let Event::Block(b) = e {
                if !checkpoint || b.backfill || b.status == buddy::Status::Accepted {
                    hs.entry(b.height).or_insert_with(|| b.block.header.clone());
                }
            }
        }
        if !crate::db::check_firewood(&st.read().unwrap(), cfg.net, &hs)? {
            ensure!(!hs.contains_key(&(start + 64)), "incomplete settlement chain for Firewood checkpoint {start}");
            continue;
        }
        match seed_from(&hs, start, &gas) {
            Ok(c) => break (c, hash),
            Err(e) if hs.keys().last().is_some_and(|h| *h >= start + 64) => return Err(e),
            Err(_) => {}
        }
    };
    if let Some(s) = snap {
        if start == s.exec_height {
            ensure!(fin_hash.0 == s.exec_block_hash, "block {start} hash {fin_hash} != the snapshot's exec_block_hash {}", hex(&s.exec_block_hash));
        }
    }
    // the seed window must link: every block's parent is the block below it
    for (n, (_, _, p)) in headers.range(start.saturating_sub(cfg.seed_back) + 1..=start) {
        if let Some((_, h, _)) = headers.get(&(n - 1)) {
            ensure!(p == h, "seed window: block {n} parent {p} != hash of {} {h}", n - 1);
        }
    }
    println!("SEED gas clock at {start} from {} blocks of [{from}, {start}] in {:.2} s; {} events held", headers.len(), t0.elapsed().as_secs_f64(), held.len());
    let mut known = known_hashes;
    for (n, (_, h, _)) in &headers {
        known.insert(*n, *h);
    }
    if let Some(out) = &cfg.seed_hashes {
        let lo = start.saturating_sub(cfg.seed_back);
        let mut m = out.lock().unwrap();
        m.extend(headers.range(lo..=start).map(|(n, (_, h, _))| (*n, *h)));
        let got = headers.range(lo..=start).count();
        println!("SEED search block hashes: {got} of [{lo}, {start}] ({} wanted)", start - lo + 1);
    }
    let hashes = Hashes { known: std::cell::RefCell::new(known), fallback: Box::new(|n| Err(anyhow!("no hash of block {n}: below the stream window"))) };
    let fin = Fin { height: start, hash: fin_hash, header: headers[&start].0.clone(), clock, verified: start.saturating_sub(1) };
    let gas_log = std::fs::OpenOptions::new().create(true).append(true).open(&gas_path)?;
    let mut lp = Loop { st, cfg, snap, hook, hashes, codes: CodeCache::default(), gas_log, fold_file, fold_t: None, fin, layers: HashMap::new(), seq: 0, arrivals: BTreeMap::new(), finals: BTreeMap::new(), head: fin_hash, rep: LReport::default(), refused: None, unrooted: None, pf };
    lp.finals.insert(start, fin_hash);
    if let Some(f) = lp.hook.as_deref_mut() {
        let tip = Tip { height: start, hash: fin_hash, header: lp.fin.header.clone(), clock, done_ns: buddy::clock::wall_ns() };
        f(&st.read().unwrap(), None, &tip).context("start check")?;
    }
    feed.resume(start + 1, false);
    // after a stall: drop events until the new subscription starts
    let mut waiting = false;
    loop {
        if STOP.load(std::sync::atomic::Ordering::Relaxed) || cfg.to.is_some_and(|t| lp.fin.height >= t) {
            break;
        }
        let ev = match held.pop_front() {
            Some(e) => Some(e),
            None => feed.next(cfg.idle),
        };
        let r = match ev {
            None if connected && !waiting => Err(("idle", format!("no event for {:?} while connected", cfg.idle))),
            None => Ok(()),
            Some(Event::Connected { n, from }) => {
                connected = true;
                waiting = false;
                if !lp.layers.is_empty() {
                    println!("CONNECTED {n} from {from:?}: dropping {} layers (the stream starts again)", lp.layers.len());
                    lp.drop_all()?;
                }
                Ok(())
            }
            Some(Event::Disconnected(m)) => {
                if connected {
                    println!("DISCONNECTED: {m}");
                }
                connected = false;
                Ok(())
            }
            Some(Event::Fatal(e)) => bail!("buddy: {e}"),
            Some(Event::SubError(e)) => {
                println!("SUBERROR {} {}", e.code, e.message);
                Ok(())
            }
            Some(Event::Block(b)) if waiting => {
                feed.verified(b.hash, Err("dropped: waiting for a new subscription".into()));
                Ok(())
            }
            Some(_) if waiting => Ok(()),
            Some(Event::Block(b)) => {
                let hash = b.hash;
                match lp.on_block(b) {
                    Ok(Ok(())) => {
                        feed.verified(hash, lp.refused.take().map_or(Ok(()), Err));
                        lp.finish_root()?;
                        Ok(())
                    }
                    Ok(Err(st)) => {
                        feed.verified(hash, Err(format!("stall {}", st.0)));
                        Err(st)
                    }
                    Err(e) => {
                        feed.verified(hash, Err(format!("{e:#}")));
                        return Err(e);
                    }
                }
            }
            Some(Event::Accepted(a)) => lp.on_accepted(a.height, a.hash, a.rx_wall, a.recv_ns)?,
            Some(_) => Ok(()),
        };
        if let Err((kind, m)) = r {
            *lp.rep.stalls.entry(kind).or_default() += 1;
            println!("STALL {kind}: {m}; dropping {} layers, resubscribe from {}", lp.layers.len(), lp.fin.height + 1);
            lp.drop_all()?;
            lp.rep.resumes.push(lp.fin.height + 1);
            feed.resume(lp.fin.height + 1, true);
            held.clear();
            waiting = true;
            connected = false;
        }
    }
    lp.gas_log.flush()?;
    Ok(lp.rep)
}

/// Ok(Err((kind, message))): a stall (resubscribe); Err: a hard error (stop).
type Step = Result<std::result::Result<(), (&'static str, String)>>;

fn stall(s: Stall) -> Step {
    Ok(Err(match s {
        Stall::UnknownParent(m) => ("unknown_parent", m),
        Stall::UnknownAccepted(m) => ("unknown_accepted", m),
        Stall::TooMany(m) => ("too_many_layers", m),
    }))
}

impl Loop<'_, '_> {
    /// The hashes from the last final (exclusive) up to `hash`, lowest first.
    fn chain(&self, hash: B256) -> Vec<B256> {
        let mut v = vec![];
        let mut h = hash;
        while let Some(l) = self.layers.get(&h) {
            v.push(h);
            h = l.b.parent;
        }
        v.reverse();
        v
    }

    fn head_of(&self) -> B256 {
        self.layers.values().max_by_key(|l| (l.b.height, std::cmp::Reverse(l.seq))).map_or(self.fin.hash, |l| l.b.hash)
    }

    /// Sets the store's head layer and runs the hook when the head block changed.
    fn update_head(&mut self) -> Result<()> {
        let h = self.head_of();
        let spec = self.layers.get(&h).and_then(|l| l.spec.clone());
        self.st.write().unwrap().set_head(spec);
        if h == self.head {
            return Ok(());
        }
        self.head = h;
        self.rep.heads += 1;
        let Some(f) = self.hook.as_deref_mut() else { return Ok(()) };
        store::base::alog::set(self.layers.get(&h).map_or(self.fin.height, |l| l.b.height), 4);
        let s = self.st.read().unwrap();
        match self.layers.get(&h) {
            Some(l) => {
                let tip = Tip { height: l.b.height, hash: h, header: l.b.block.header.clone(), clock: l.clock, done_ns: buddy::clock::wall_ns() };
                f(&s, Some((&l.b.block, &l.touched)), &tip).with_context(|| format!("block {} check", l.b.height))
            }
            None => {
                let tip = Tip { height: self.fin.height, hash: h, header: self.fin.header.clone(), clock: self.fin.clock, done_ns: buddy::clock::wall_ns() };
                f(&s, None, &tip).context("head check")
            }
        }
    }

    fn drop_all(&mut self) -> Result<()> {
        self.layers.clear();
        self.arrivals.clear();
        self.update_head()
    }

    fn on_block(&mut self, b: Arc<Blk>) -> Step {
        self.finish_root()?; // normally done already, right after the last block's answer
        let n = b.height;
        if n <= self.fin.height {
            if self.finals.get(&n) != Some(&b.hash) {
                self.rep.late += 1;
                println!("LATE block {n} {} at or below the last final {} (final there: {}): ignored", b.hash, self.fin.height, self.finals.get(&n).map_or("unknown".into(), short));
            }
            return Ok(Ok(()));
        }
        if self.layers.contains_key(&b.hash) {
            return Ok(Ok(()));
        }
        let parent_is_fin = b.parent == self.fin.hash && n == self.fin.height + 1;
        let parent_ok = parent_is_fin || self.layers.get(&b.parent).is_some_and(|p| p.b.height + 1 == n);
        if !parent_ok {
            return stall(Stall::UnknownParent(format!("block {n} {} has parent {}, which is neither a layer nor the last final {} {}", b.hash, b.parent, self.fin.height, self.fin.hash)));
        }
        if self.layers.len() >= self.cfg.max_layers {
            return stall(Stall::TooMany(format!("{} layers above the last final {}", self.layers.len(), self.fin.height)));
        }
        self.seq += 1;
        // a backfill block on the last final with nothing open: straight to the store
        let direct = b.backfill && parent_is_fin && self.layers.is_empty();
        let l = match self.exec(b.clone(), !direct) {
            Ok(l) => l,
            Err(e) if self.cfg.soft_verify && !b.backfill => {
                self.rep.refused += 1;
                println!("REFUSED block {n} {}: {e:#} (not accepted: no hard stop)", b.hash);
                self.refused = Some(format!("{e:#}"));
                return Ok(Ok(()));
            }
            Err(e) => return Err(e),
        };
        self.arrivals.entry(n).or_default().push((b.hash, self.seq, b.rx_wall));
        if l.spec.as_ref().is_some_and(|s| !s.rooted) {
            self.unrooted = Some(b.hash);
        }
        self.layers.insert(b.hash, l);
        if b.backfill {
            // backfill blocks are final: persist (this one and anything open below it)
            self.accept(b.hash, None)?;
        }
        self.update_head()?;
        Ok(Ok(()))
    }

    /// After the search was told (the block's verified answer sent): the trie work of the last
    /// state-only layer, so it becomes a rooted layer the next block can build on.
    fn finish_root(&mut self) -> Result<()> {
        let Some(h) = self.unrooted.take() else { return Ok(()) };
        let Some(l) = self.layers.get(&h) else { return Ok(()) };
        let n = l.b.height;
        store::base::alog::set(n, 2);
        let p_spec = self.layers.get(&l.b.parent).and_then(|p| p.spec.clone());
        let ru0 = thread_rusage();
        let t = Instant::now();
        let sp = {
            let store = self.st.read().unwrap();
            store.spec(p_spec.as_deref(), &l.w).with_context(|| format!("block {n} layer"))?
        };
        let ms = t.elapsed().as_secs_f64() * 1e3;
        let ru1 = thread_rusage();
        BLOCK_MAJFLT.fetch_add((ru1.0 - ru0.0) as u64, std::sync::atomic::Ordering::Relaxed);
        let (root, sp) = (sp.root, Arc::new(sp));
        let l = self.layers.get_mut(&h).unwrap();
        l.spec = Some(sp.clone());
        l.root = root;
        self.rep.layer_ms.push(ms);
        if self.head == h {
            self.st.write().unwrap().set_head(Some(sp));
        }
        if self.cfg.per_block {
            println!("ROOT {n} {} layer {ms:.3} ms root {} layer_majflt {} layer_invcsw {} rooted {:.2} ms after recvNs", short(&h), &hex(&root)[..16], ru1.0 - ru0.0, ru1.1 - ru0.1, ms_since(l.b.recv_ns));
        }
        Ok(())
    }

    fn on_accepted(&mut self, height: u64, hash: B256, rx_wall: u64, recv_ns: u64) -> Step {
        self.finish_root()?;
        if height <= self.fin.height {
            if let Some(f) = self.finals.get(&height) {
                if *f != hash {
                    return Err(anyhow!("accepted {height} {hash}, but {f} is final at that height"));
                }
            }
            return Ok(Ok(()));
        }
        if !self.layers.contains_key(&hash) {
            return stall(Stall::UnknownAccepted(format!("accepted {height} {hash} was never received as a block (last final {})", self.fin.height)));
        }
        self.accept(hash, Some((rx_wall, recv_ns)))?;
        self.update_head()?;
        Ok(Ok(()))
    }

    /// Executes block b on its parent (a layer or the last final). `layer`: build a
    /// speculative layer; else the block is persisted at once by the caller.
    fn exec(&mut self, b: Arc<Blk>, layer: bool) -> Result<Layer> {
        let n = b.height;
        let h = &b.block.header;
        let parent = self.layers.get(&b.parent);
        let on_layer = parent.is_some();
        let (p_time, p_clock, p_verified, p_spec) = match parent {
            Some(p) => (p.b.block.header.time, p.clock, p.verified, p.spec.clone()),
            None => (self.fin.header.time, self.fin.clock, self.fin.verified, None),
        };
        if let Some(s) = self.snap {
            if n == s.header_height {
                ensure!(b.hash.0 == s.header_hash, "block {n}: hash {} != the snapshot's header_hash {}", b.hash, hex(&s.header_hash));
                ensure!(h.root.0 == s.state_root && h.settled().height == s.exec_height, "block {n}: root {} settled {} != the snapshot's state_root {} exec_height {}", h.root, h.settled().height, hex(&s.state_root), s.exec_height);
            }
        }
        let chain = self.chain(b.parent);
        // the header carries the post-execution root of its settled block (an ancestor)
        let (mut verified, mut settle, mut checked) = (p_verified, None, None);
        if self.cfg.header_roots {
            let owner = sae::settle::root_owner(h);
            ensure!(owner < n, "block {n}: synchronous header (root of itself): pre-SAE blocks are not supported");
            if owner > p_verified {
                let ours = if owner <= self.fin.height {
                    self.st.read().unwrap().root_at(owner).ok_or_else(|| anyhow!("block {n} carries the root of {owner}, which the store no longer keeps (lag over roots_kept)"))?
                } else {
                    let l = chain.iter().map(|x| &self.layers[x]).find(|l| l.b.height == owner).ok_or_else(|| anyhow!("block {n}: no layer at {owner} on its chain"))?;
                    l.root
                };
                if ours != h.root.0 {
                    eprintln!("ROOT MISMATCH: header {n} {} carries the root of block {owner}: header {} ours {}", b.hash, h.root, hex(&ours));
                    bail!("wrong state root after block {owner} (header {n}): hard stop");
                }
                self.rep.roots_checked += 1;
                verified = owner;
                settle = Some(owner);
                checked = Some(owner);
            }
        }
        // BLOCKHASH follows this block's own chain
        for x in &chain {
            self.hashes.put(self.layers[x].b.height, *x);
        }
        let mut c = p_clock;
        let (unix, nanos) = h.block_time();
        c.before_block(unix, nanos);
        let base_fee = c.price();
        // the prefetch gets the block just before its real execution (a try_send; live only)
        let ticket = match self.pf {
            Some(p) if !b.backfill => p.submit(b.clone(), base_fee, p_time, p_spec.clone()),
            _ => None,
        };
        // a live block's layer is state only here: the search is told right after execution
        // and the trie work (`finish_root`) runs after that
        let early = layer && !b.backfill;
        store::base::alog::set(n, 1);
        let ru0 = thread_rusage();
        let t0 = Instant::now();
        let start_ms = if b.backfill { 0.0 } else { ms_since(b.recv_ns) };
        let store = self.st.read().unwrap();
        let at = store.at(p_spec.as_deref());
        let base = StoreBase { store: &at, hashes: &self.hashes, codes: &self.codes };
        // backfill blocks too when a final hook wants them (the epoch worker's pre-values)
        let record = self.cfg.record_txs && (!b.backfill || self.cfg.on_final.is_some());
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| if record { sae::run::execute_recorded(self.cfg.net, &b.block, base_fee, p_time, base) } else { sae::run::execute(self.cfg.net, &b.block, base_fee, p_time, base) }));
        let mut out = match out {
            Ok(o) => o?,
            Err(p) => bail!("block {n}: {}", p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "panic".into())),
        };
        let t1 = Instant::now();
        let ru1 = thread_rusage();
        if let Some(t) = ticket {
            t.done((ru1.0 - ru0.0) as u64);
        }
        store::base::alog::set(n, 2);
        let (w, mut touched) = writes::build(&out.db, &at, n, b.hash.0)?;
        if record {
            touched.tx_sets = Some(Arc::new(std::mem::take(&mut out.db.sets)));
            touched.tx_gas = out.result.txs.iter().map(|r| r.gas_used).collect();
            touched.tx_env = Some((base_fee, p_time));
        }
        let gas = out.gas_consumed;
        drop(out);
        let t2 = Instant::now();
        let clock = sae::clock::step(&p_clock, h, gas)?.after;
        let (spec, root) = if early {
            let sp = store.spec_state(p_spec.as_deref(), &w).with_context(|| format!("block {n} state layer"))?;
            (Some(Arc::new(sp)), [0; 32])
        } else if layer {
            let sp = store.spec(p_spec.as_deref(), &w).with_context(|| format!("block {n} layer"))?;
            let r = sp.root;
            (Some(Arc::new(sp)), r)
        } else {
            (None, [0; 32])
        };
        drop(store);
        let t3 = Instant::now();
        let ru3 = thread_rusage();
        BLOCK_MAJFLT.fetch_add((ru3.0 - ru0.0) as u64, std::sync::atomic::Ordering::Relaxed);
        self.hashes.put(n, b.hash);
        let (e, wr, sp) = ((t1 - t0).as_secs_f64() * 1e3, (t2 - t1).as_secs_f64() * 1e3, (t3 - t2).as_secs_f64() * 1e3);
        self.rep.executed += 1;
        self.rep.txs += b.block.txs.len() as u64;
        self.rep.exec_ms.push(e);
        let mut l = Layer { b: b.clone(), seq: self.seq, w, touched: Arc::new(touched), gas, clock, verified, settle, spec, root };
        let (persist_ms, root_txt) = if early {
            (String::new(), format!("state {sp:.3} ms state_majflt {}", ru3.0 - ru1.0))
        } else if layer {
            self.rep.layer_ms.push(sp);
            (String::new(), format!("layer {sp:.3} ms root {}", &hex(&root)[..16]))
        } else {
            // direct: persisted now, so "executed and root checked" includes the store
            let t = Instant::now();
            l.root = self.persist(&l)?;
            let st_ms = t.elapsed().as_secs_f64() * 1e3;
            (format!(" store {st_ms:.3} ms"), format!("root {}", &hex(&l.root)[..16]))
        };
        let lag = if b.backfill {
            " backfill".to_string()
        } else {
            let ms = ms_since(b.recv_ns);
            self.rep.recv_done_ms.push(ms);
            format!(" done {ms:.2} ms after recvNs")
        };
        if self.cfg.per_block {
            println!(
                "BLOCK {n} {} txs {} gas {gas} accts {} slots {} start {start_ms:.2} ms exec {e:.3} ms writes {wr:.3} ms{persist_ms} {root_txt} {}parent {}{lag} layers {}{} exec_majflt {} exec_invcsw {}",
                short(&b.hash),
                b.block.txs.len(),
                l.touched.accounts.len(),
                l.touched.slots.len(),
                checked.map(|o| format!("header root of {o} ok ")).unwrap_or_default(),
                if on_layer { "layer" } else { "final" },
                self.layers.len() + layer as usize,
                if self.fold_t.is_some() { " folding" } else { "" },
                ru1.0 - ru0.0,
                ru1.1 - ru0.1
            );
        }
        Ok(l)
    }

    /// Writes one block to the store (settle of its header's owner first, then apply,
    /// gas log, folds: the order of `run::run`). Returns the store's root.
    fn persist(&mut self, l: &Layer) -> Result<[u8; 32]> {
        let n = l.b.height;
        store::base::alog::set(n, 3);
        let mut store = self.st.write().unwrap();
        if let Some(o) = l.settle {
            let t = Instant::now();
            store.settle(o)?;
            let ms = t.elapsed().as_secs_f64() * 1e3;
            if ms > 20.0 {
                println!("SLOW settle({o}) {ms:.1} ms before block {n} (log fsync, or a folded base becoming the manifest's and old files deleted)");
            }
        }
        let t = Instant::now();
        // A process exit after WAL sync must leave enough gas history to restart.
        writeln!(self.gas_log, "{n} {}", l.gas)?;
        store.set_block_time(n, l.b.block.header.time);
        // archive mode keeps the raw block bytes in the log record
        let root = if store.archive() { store.apply_block_raw(&l.w, &l.b.raw)? } else { store.apply_block(&l.w)? };
        self.rep.store_ms.push(t.elapsed().as_secs_f64() * 1e3);
        if l.spec.is_some() && root != l.root {
            eprintln!("LAYER ROOT MISMATCH at block {n} {}: layer {} store {}", l.b.hash, hex(&l.root), hex(&root));
            bail!("wrong state root after block {n}: the layer root differs from the persisted one: hard stop");
        }
        if self.cfg.fold_every > 0 && n % self.cfg.fold_every == 0 {
            store.request_fold_by("every");
        }
        if !store.is_firewood() && self.fold_t.is_none() && self.fold_file.exists() {
            std::fs::remove_file(&self.fold_file)?;
            if !store.request_fold_by("file") {
                println!("FOLD file after block {n}: a fold is already requested or running, ignored");
            }
        }
        if self.fold_t.is_none() && store.fold_running() {
            self.fold_t = Some((n, Instant::now()));
            println!("FOLD frozen at block {n}: merging on a side thread");
        }
        let tp = Instant::now();
        if store.poll_fold(false)? {
            let pause = tp.elapsed().as_secs_f64() * 1e3;
            let (_, t) = self.fold_t.take().unwrap_or((n, tp));
            // the new base (after a resumed fold the first block seen folding is later)
            let fb = store.base_height();
            println!("FOLD switched after block {n}: base of block {fb}, fold wall {:.1} s, switch pause {pause:.1} ms, {} MB kept cached (source was cached), old base {} MB punched in {} pieces, disk peak {} MB, fold thread {:.1} s", t.elapsed().as_secs_f64(), store.stats.fold_cache.kept >> 20, store.stats.fold_cache.punched >> 20, store.stats.fold_cache.pieces, store.stats.fold_cache.peak_disk >> 20, store.stats.fold_cache.ms / 1e3);
        }
        if !self.cfg.header_roots && n % 64 == 0 {
            store.settle(n)?;
        }
        drop(store);
        // BLOCKHASH of a final height is the final block's (a sibling may have set it last)
        self.hashes.put(n, l.b.hash);
        self.fin = Fin { height: n, hash: l.b.hash, header: l.b.block.header.clone(), clock: l.clock, verified: l.verified };
        self.finals.insert(n, l.b.hash);
        while self.finals.len() > 4096 {
            self.finals.pop_first();
        }
        self.rep.persisted += 1;
        Ok(root)
    }

    /// `hash` and its unwritten ancestors to the store, lowest first; then every layer that
    /// does not descend from it is dropped and the rest are rebuilt on the new store.
    fn accept(&mut self, hash: B256, acc: Option<(u64, u64)>) -> Result<()> {
        for x in self.chain(hash) {
            let l = self.layers.remove(&x).unwrap();
            if l.spec.is_some() {
                self.persist(&l)?;
            }
            if let Some(f) = &self.cfg.on_final {
                f(&l.b.block, &l.touched);
            }
            let n = l.b.height;
            if let Some(v) = self.arrivals.remove(&n) {
                if v.len() >= 2 {
                    let first = v.iter().min_by_key(|a| a.1).unwrap();
                    let second = v.iter().filter(|a| a.1 != first.1).min_by_key(|a| a.1).unwrap();
                    let won = first.0 == x;
                    self.rep.forks += 1;
                    self.rep.first_won += won as u64;
                    let others: Vec<String> = v.iter().filter(|a| a.1 != first.1 && a.1 != second.1).map(|a| format!("{}", a.0)).collect();
                    println!(
                        "FORK height {n} blocks {} first {} second {} accepted {x} first_won {won} second_after_ms {:.1}{}",
                        v.len(),
                        first.0,
                        second.0,
                        (second.2 as f64 - first.2 as f64) / 1e6,
                        if others.is_empty() { String::new() } else { format!(" others {}", others.join(",")) }
                    );
                }
            }
            if self.cfg.per_block {
                let a = match acc {
                    Some((rx, recv)) if x == hash => {
                        let ms = ms_since(rx);
                        self.rep.acc_persist_ms.push(ms);
                        format!("persisted {ms:.2} ms after the accepted frame, {:.2} ms after its recvNs", ms_since(recv))
                    }
                    Some(_) => "persisted as an ancestor of an accepted block".into(),
                    None => "persisted (backfill)".into(),
                };
                if l.spec.is_some() || acc.is_some() {
                    println!("FINAL {n} {} {a}; {:.2} ms after its recvNs", short(&x), ms_since(l.b.recv_ns));
                }
            }
        }
        while self.arrivals.first_key_value().is_some_and(|(h, _)| *h <= self.fin.height) {
            self.arrivals.pop_first();
        }
        // keep only descendants of the new final; rebuild them on the new store
        let mut rest: Vec<Layer> = self.layers.drain().map(|(_, l)| l).collect();
        rest.sort_by_key(|l| (l.b.height, l.seq));
        let mut kept: HashMap<B256, Option<Arc<Spec>>> = HashMap::new();
        for mut l in rest {
            let parent_spec = if l.b.parent == self.fin.hash && l.b.height == self.fin.height + 1 {
                Some(None)
            } else {
                kept.get(&l.b.parent).cloned()
            };
            let Some(ps) = parent_spec else {
                self.rep.lost += 1;
                println!("LOST height {} {} (not a descendant of the accepted {} {})", l.b.height, l.b.hash, self.fin.height, self.fin.hash);
                continue;
            };
            let sp = self.st.read().unwrap().spec(ps.as_deref(), &l.w).with_context(|| format!("rebuild layer {}", l.b.height))?;
            if sp.root != l.root {
                eprintln!("LAYER ROOT MISMATCH at rebuild of block {} {}: was {} now {}", l.b.height, l.b.hash, hex(&l.root), hex(&sp.root));
                bail!("wrong state root after block {}: a rebuilt layer root differs: hard stop", l.b.height);
            }
            let sp = Arc::new(sp);
            kept.insert(l.b.hash, Some(sp.clone()));
            l.spec = Some(sp);
            self.layers.insert(l.b.hash, l);
        }
        Ok(())
    }
}
