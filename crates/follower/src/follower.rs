//! The follower thread: the stock bootstrap of the P-Chain and the C-Chain
//! (beacon polls, fetch, execute), then one Snowman engine per chain as a
//! stock non-validator, backfill, the block puller (scheduler seam), answers to peers' Gets and
//! tx out. It feeds `node::layers` through [`crate::FollowerFeed`].

use crate::accids::{AccIds, ACC_IDS};
use crate::boot::BootPoll;
use crate::pengine::{p_tip_text, parse_p, read_p_tip, PEnv, PSt, PState, P_CHAIN, PB};
use crate::sample::{sample, Rng};
use crate::sched::{min_delay_ms, quantiles_us, Aimed, Pacer, Scheduler, Slot};
use crate::network::Network;
use crate::events::{BootstrapWeights, RecentP, Target};
use crate::{pvm, ArchiveMeta, BlockInfo, Cmd, Forecast, Shared};
use alloy_primitives::B256;
use anyhow::{anyhow, bail, ensure, Result};
use crate::wire::Wire;
use avanet::{Event as NEv, Id, NodeId};
use buddy::{Acc, Blk, Event as BEv, Status};
use pchain::PChain;
use sae::header::CBlock;
use snowman::engine::{Block as SBlock, Engine, Env};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

const REQ_DEADLINE: Duration = Duration::from_secs(2);
const DISC_LO: u32 = 0x8000_0000;
const DISC_HI: u32 = 0xBFFF_FFFF;
/// proposer slots handed to the scheduler per height (slots 0..5)
const SLOTS: u64 = 5;
const BF_LO: u32 = 0xE000_0000;
const P_BOOT_LO: u32 = 0xC000_0000;
const P_BOOT_HI: u32 = 0xC7FF_FFFF;
const C_BOOT_LO: u32 = 0xC800_0000;
const C_BOOT_HI: u32 = 0xCFFF_FFFF;
/// blocks kept below the last accepted (answers to peers' Gets, parents)
const KEEP_BELOW: u64 = 256;
/// The wanted peer set grows by one validator per this (the Go node's
/// outbound dial rate is 50/s). Was 1.5 s: the C bootstrap waits for 75% of
/// the stake connected, 97 validators on mainnet (2026-12-02), so 150 to
/// 170 s of every restart went to this wait.
const WANT_EVERY: Duration = Duration::from_millis(20);
/// the accepted ids (`AccIds`) in the follower dir
const ACC_IDS_FILE: &str = "accepted-ids";

/// A peer whose accepted height is this far below the queried height is
/// behind: an id it names that we do not know is an old block pruned from our
/// map, not a new one.
const STALE_BEHIND: u64 = 32;

/// (hit, named height) of a discovery answer for `height`. A stale peer's
/// unknown id is no hit, and its accepted height is what it names, so the
/// scheduler backs it off instead of holding the plan as found.
fn disc_answer(height: u64, new_id: bool, named_h: Option<u64>, accepted_height: u64) -> (bool, Option<u64>) {
    if new_id && accepted_height + STALE_BEHIND < height {
        return (false, Some(accepted_height));
    }
    (new_id || named_h.is_some_and(|h| h >= height), named_h)
}
/// The fetched containers of a C backfill, in walk order (tip first), as dump
/// records `[u64 LE height][u32 LE len][container]` (`block::Dump`); deleted
/// after a successful round. Resume only on the freshly polled accepted chain.
pub const BACKFILL_FILE: &str = "backfill.tmp";
/// Backfill blocks sent to the layers and not yet answered (the bound on what
/// the stream holds; the layers answer every block).
const BF_WINDOW: usize = 1024;
/// a verify waits this long for the layers' answer
const VERIFY_WAIT: Duration = Duration::from_secs(60);

fn sid(i: Id) -> snowman::Id {
    snowman::Id(i.0)
}
fn aid(i: &snowman::Id) -> Id {
    Id(i.0)
}
fn snode(n: NodeId) -> snowman::NodeId {
    snowman::NodeId(n.0)
}
fn anode(n: &snowman::NodeId) -> NodeId {
    NodeId(n.0)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(o)
}

pub fn short(i: &Id) -> String {
    i.0[..6].iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum St {
    Unverified,
    Verified,
    Accepted,
    Rejected,
}

/// One C-Chain block as the VM holds it.
struct CB {
    id: Id,
    parent: Id,
    height: u64,
    ts: u64,
    ph: u64,
    epoch: Option<(u64, u64, i64)>,
    raw: Arc<Vec<u8>>,
    eth: B256,
    eth_parent: B256,
    stamp_ms: u64,
    /// ACP-226 MinDelayExcess of the header (None before it existed)
    mde: Option<u64>,
    recv_ns: u64,
    st: St,
    cblock: Option<CBlock>,
    /// when the follower handled the Put (wall ns), and check calls so far
    put_ns: u64,
    tries: u32,
    /// first verify call (wall ns, 0 = none yet)
    verify_ns: u64,
    archive: Option<ArchiveMeta>,
}

impl CB {
    fn info(&self, backfill: bool) -> BlockInfo {
        BlockInfo {
            height: self.height, hash: self.eth.0, parent: self.eth_parent.0,
            id: self.id.0, parent_id: self.parent.0, time_ms: self.stamp_ms, backfill,
        }
    }
}

/// A backfill on disk: the records of [`BACKFILL_FILE`] by walk position
/// (0 is the tip), (file offset, receive ns).
struct Fetched {
    file: std::fs::File,
    idx: Vec<(u64, u64)>,
}

impl Fetched {
    // A restart may append newer blocks before extending the unfinished walk.
    // The index only locates candidates. Their hashes are checked in fetch_back.
    fn resume(file: &mut std::fs::File, from: u64, top: u64) -> Result<Vec<(u64, u64)>> {
        use std::io::{BufReader, Read, Seek, SeekFrom};
        let size = file.metadata()?.len();
        let mut r = BufReader::with_capacity(1 << 20, &*file);
        let mut off = 0;
        let mut saved = Vec::new();
        while size - off >= 12 {
            let mut hd = [0u8; 12];
            r.read_exact(&mut hd)?;
            let height = u64::from_le_bytes(hd[..8].try_into().unwrap());
            let len = u32::from_le_bytes(hd[8..].try_into().unwrap()) as u64;
            if size - off - 12 < len { break }
            ensure!(len > 0 && len <= avanet::proto::MAX_MESSAGE_SIZE as u64, "bad backfill record at {off}");
            if (from..=top).contains(&height) {
                saved.push((height, off));
            }
            r.seek_relative(len as i64)?;
            off += 12 + len;
        }
        drop(r);
        if off < size { file.set_len(off)?; }
        file.seek(SeekFrom::Start(off))?;
        saved.sort_unstable();
        Ok(saved)
    }

    fn record(file: &std::fs::File, off: u64) -> Result<(u64, Vec<u8>)> {
        use std::os::unix::fs::FileExt;
        let mut hd = [0u8; 12];
        file.read_exact_at(&mut hd, off)?;
        let len = u32::from_le_bytes(hd[8..].try_into().unwrap()) as usize;
        ensure!(len > 0 && len <= avanet::proto::MAX_MESSAGE_SIZE, "bad backfill record at {off}");
        let mut raw = vec![0u8; len];
        file.read_exact_at(&mut raw, off + 12)?;
        Ok((u64::from_le_bytes(hd[..8].try_into().unwrap()), raw))
    }

    fn read(&self, i: usize) -> Result<CB> {
        let (off, recv_ns) = self.idx[i];
        let (h, raw) = Self::record(&self.file, off)?;
        let b = parse_c(raw, recv_ns, 0).map_err(|e| anyhow!("backfill file: record {i}: {e}"))?;
        ensure!(b.height == h, "backfill file: record {i} height {}", b.height);
        Ok(b)
    }

    /// (height, pvm id) of record `i`, without the C decode.
    fn id(&self, i: usize) -> Result<(u64, Id)> {
        let (h, raw) = Self::record(&self.file, self.idx[i].0)?;
        let e = pvm::parse(&raw).ok_or_else(|| anyhow!("backfill file: record {i} is no proposervm block"))?;
        Ok((h, Id(e.id)))
    }
}

/// A proposervm time below `min_ts` (the accepted tip's) can never extend
/// the accepted chain (child time >= parent time): such a block gets the
/// header only, no tx decode or sender recovery (blk_of decodes it in full if
/// it is ever needed).
fn parse_c(raw: Vec<u8>, recv_ns: u64, min_ts: u64) -> Result<CB, String> {
    let e = pvm::parse(&raw).ok_or("not a post-fork proposervm block")?;
    if e.ty == 1 {
        return Err("option block on the C-Chain".into());
    }
    let (cb, head) = if e.ts < min_ts {
        (None, Some(sae::header::decode_head(e.inner).map_err(|x| format!("inner block: {x:#}"))?))
    } else {
        (Some(sae::header::decode_block(e.inner).map_err(|x| format!("inner block: {x:#}"))?), None)
    };
    let (h, eth) = match (&cb, &head) {
        (Some(c), _) => (&c.header, c.hash),
        (None, Some((h, x))) => (h, *x),
        (None, None) => unreachable!(),
    };
    let stamp_ms = h.time_milliseconds.unwrap_or(h.time.saturating_mul(1000));
    let mde = h.min_delay_excess;
    let (id, parent, ts, ph, height, eth_parent) = (Id(e.id), Id(e.parent), e.ts, e.p_height, h.number, h.parent_hash);
    let epoch = e.epoch.filter(|epoch| *epoch != (0, 0, 0));
    Ok(CB { id, parent, height, ts, ph, epoch, raw: Arc::new(raw), eth, eth_parent, stamp_ms, mde, recv_ns, st: St::Unverified, cblock: cb, put_ns: buddy::clock::wall_ns(), tries: 0, verify_ns: 0, archive: None })
}

fn blk_of(b: &mut CB, backfill: bool) -> Result<Arc<Blk>, String> {
    let cblock = match b.cblock.take() {
        Some(c) => c,
        None => {
            let e = pvm::parse(&b.raw).ok_or("not a proposervm block")?;
            sae::header::decode_block(e.inner).map_err(|x| format!("{x:#}"))?
        }
    };
    let inner = pvm::parse(&b.raw).ok_or("not a proposervm block")?.inner.to_vec();
    let now = buddy::clock::wall_ns();
    Ok(Arc::new(Blk {
        height: b.height,
        hash: b.eth,
        parent: b.eth_parent,
        raw: inner,
        block: cblock,
        status: Status::Seen,
        backfill,
        recv_ns: b.recv_ns,
        send_ns: now,
        rx_wall: now,
        rx_mono: buddy::clock::mono_ns(),
        parse_ns: 0,
        decode_ns: 0,
    }))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Get,
    Query,
}

enum Def {
    GetFailed(snowman::NodeId, u32),
    QueryFailed(snowman::NodeId, u32),
}

#[derive(Default, Debug, Clone)]
pub struct Counters {
    /// verify calls refused at once because the block waits for its P height
    pub p_wait_skips: u64,
    pub queries: u64,
    pub gets: u64,
    pub chits: u64,
    pub puts: u64,
    pub get_failed: u64,
    pub query_failed: u64,
    pub unsendable: u64,
    pub verify_ok: u64,
    pub verify_fail: u64,
    pub refused: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub disc_polls: u64,
    pub disc_gets: u64,
    pub disc_limited: u64,
    pub disc_failed: u64,
    pub peer_gets: u64,
    pub peer_gets_served: u64,
    pub downs: u64,
    pub backfills: u64,
    pub rebackfills: u64,
}

/// The VM, sender and samplers the engine sees.
pub struct CEnv {
    shared: Arc<Shared>,
    forecast_at: Option<(Instant, u64)>,
    recent_p: RecentP,
    net: Arc<dyn Wire>,
    chain: Id,
    /// network of `chain` (Fuji for an unknown chain, as before)
    pub(crate) network: Network,
    pub pc: PChain,
    blocks: HashMap<Id, CB>,
    reqs: HashMap<(NodeId, u32), Kind>,
    deferred: VecDeque<Def>,
    rng: Rng,
    out: Sender<BEv>,
    vrx: Receiver<(B256, Result<(), String>)>,
    pub last_acc: (Id, u64),
    pub pref: Id,
    pub c: Counters,
    /// what layers refused (exec or root failure) by hash
    refused: HashSet<B256>,
    /// pvm ids that failed a check that gives the same answer every time
    /// (signer, execution); not verified again when peers name them again
    bad: HashMap<Id, String>,
    up: HashSet<NodeId>,
    log: bool,
    /// time spent in `wait_verified` (the layers' execution), left out of the step timer
    verify_wait: Duration,
    /// pvm ids older than the accepted tip (a stale peer's preference):
    /// discovery does not Get them again
    stale: HashSet<Id>,
    /// accepted ids far below the map (peers name old ones): never new
    pub acc: AccIds,
    /// C blocks whose P height is above ours: id -> (P height, since wall ns).
    /// verify() refuses them without a check until the P follower gets there;
    /// the follower then hands them to the engine again (`wake_p_waiters`).
    p_wait: HashMap<Id, (u64, u64)>,
    /// a C block named a P height above ours: poll the P engine at once
    p_nudge: bool,
}

/// A `SLOWSTEP` line for a part of a step over 20 ms (no verify wait inside).
fn slow_step(name: &str, t: Instant) {
    let ms = t.elapsed().as_secs_f64() * 1e3;
    if ms >= 20.0 {
        println!("SLOWSTEP {name} {ms:.1} ms verify_wait 0.0 ms");
    }
}

/// The step timer's name of a network event: `p.` or `c.` and the message.
fn ev_name(ev: &NEv) -> &'static str {
    let (chain, p, c) = match ev {
        NEv::Up(_) => return "up",
        NEv::Down(..) => return "down",
        NEv::Chits { chain, .. } => (chain, "p.chits", "c.chits"),
        NEv::Put { chain, .. } => (chain, "p.put", "c.put"),
        NEv::Ancestors { chain, .. } => (chain, "p.ancestors", "c.ancestors"),
        NEv::Failed { chain, .. } => (chain, "p.failed", "c.failed"),
        NEv::AcceptedFrontier { chain, .. } => (chain, "p.accepted_frontier", "c.accepted_frontier"),
        NEv::Accepted { chain, .. } => (chain, "p.accepted", "c.accepted"),
        NEv::Pushed { chain, .. } => (chain, "p.pushed", "c.pushed"),
        NEv::AppGossip { chain, .. } => (chain, "p.app_gossip", "c.app_gossip"),
        NEv::Get { chain, .. } => (chain, "p.get", "c.get"),
    };
    if *chain == P_CHAIN { p } else { c }
}

impl CEnv {
    /// The VM side over `net` and the P state `pc` (`out`, `vrx`: the
    /// layers' block events and their verify answers).
    pub fn new(net: Arc<dyn Wire>, chain: Id, pc: PChain, out: Sender<BEv>, vrx: Receiver<(B256, Result<(), String>)>, log: bool) -> CEnv {
        CEnv {
            shared: Arc::new(Shared::default()),
            forecast_at: None,
            recent_p: RecentP::default(),
            network: Network::of_chain(&chain).unwrap_or(Network::Fuji),
            net,
            chain,
            pc,
            blocks: HashMap::new(),
            reqs: HashMap::new(),
            deferred: VecDeque::new(),
            stale: HashSet::new(),
            acc: AccIds::new(ACC_IDS),
            p_wait: HashMap::new(),
            p_nudge: false,
            rng: Rng::from_time(),
            out,
            vrx,
            last_acc: (Id([0; 32]), 0),
            pref: Id([0; 32]),
            c: Counters::default(),
            refused: HashSet::new(),
            bad: HashMap::new(),
            up: HashSet::new(),
            log,
            verify_wait: Duration::ZERO,
        }
    }

    /// Marks a peer connected (Up) or not (Down).
    pub fn set_up(&mut self, peer: NodeId, up: bool) {
        if up {
            self.up.insert(peer);
        } else {
            self.up.remove(&peer);
        }
    }

    pub fn net(&self) -> &dyn Wire {
        &*self.net
    }

    pub(crate) fn vals(&self) -> Vec<(NodeId, u64)> {
        self.pc.validators(self.pc.height()).map(|s| s.validators.iter().map(|(n, w)| (NodeId(n.0), *w)).collect()).unwrap_or_default()
    }

    fn wait_verified(&mut self, hash: B256) -> Result<(), String> {
        let t = Instant::now();
        let r = self.wait_verified_at(hash, t);
        self.verify_wait += t.elapsed();
        r
    }

    fn wait_verified_at(&mut self, hash: B256, t: Instant) -> Result<(), String> {
        loop {
            let left = VERIFY_WAIT.checked_sub(t.elapsed()).ok_or("no answer from the layers")?;
            if self.shared.stopping() { return Err("layers ended".into()) }
            match self.vrx.recv_timeout(left.min(Duration::from_millis(50))) {
                Ok((h, r)) if h == hash => return r,
                Ok(_) => continue,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(_) => return Err("layers ended".into()),
            }
        }
    }

    /// The stock proposervm checks and the signer rule; then the layers
    /// execute it and check the root (Event::Block, synchronous answer).
    /// The waiting C blocks whose P height we have now (removed from the
    /// wait list), still unverified: (block, P height, waiting since ns).
    fn p_ready(&mut self) -> Vec<(SBlock, u64, u64)> {
        if self.p_wait.is_empty() {
            return vec![];
        }
        let ph = self.pc.height();
        let blocks = &self.blocks;
        let mut out = vec![];
        self.p_wait.retain(|id, w| {
            let Some(b) = blocks.get(id).filter(|b| b.st == St::Unverified) else { return false };
            if w.0 > ph {
                return true;
            }
            out.push((SBlock { id: sid(b.id), parent: sid(b.parent), height: b.height, size: b.raw.len() }, w.0, w.1));
            false
        });
        out
    }

    fn check(&mut self, id: &Id) -> Result<(), String> {
        let t0 = Instant::now();
        if let Some(e) = self.bad.get(id) {
            return Err(format!("known bad: {e}"));
        }
        let b = self.blocks.get(id).ok_or("unknown block")?;
        let p = self.blocks.get(&b.parent).ok_or("parent not held")?;
        if !matches!(p.st, St::Verified | St::Accepted) {
            return Err("parent not verified".into());
        }
        if Some(b.height) != p.height.checked_add(1) {
            self.bad.insert(*id, "height is not parent + 1".into());
            return Err("height is not parent + 1".into());
        }
        if b.eth_parent != p.eth {
            self.bad.insert(*id, "inner parent mismatch".into());
            return Err("inner parent mismatch".into());
        }
        if b.ph < p.ph {
            self.bad.insert(*id, "P height not monotonic".into());
            return Err("P height not monotonic".into());
        }
        if b.ts < p.ts {
            self.bad.insert(*id, "time not monotonic".into());
            return Err("time not monotonic".into());
        }
        let now_s = avanet::now_ns() / 1_000_000_000;
        if b.ts > now_s + 10 {
            return Err("time too far ahead".into());
        }
        if b.ph > self.pc.height() {
            let (need, ours) = (b.ph, self.pc.height());
            self.p_wait.insert(*id, (need, buddy::clock::wall_ns()));
            self.p_nudge = true;
            return Err(format!("P height {need} not reached (ours {ours})"));
        }
        slow_step("c.check.head", t0);
        let t1 = Instant::now();
        let e = pvm::parse(&b.raw).ok_or("parse")?;
        // block.go:134 (normal operation): the epoch acp181 gives
        let pe = pvm::parse(&p.raw).and_then(|x| x.epoch);
        let want = pvm::expected_epoch_on(self.network.granite(), p.ph, pe, p.ts, b.ts);
        if e.epoch.filter(|x| *x != (0, 0, 0)) != want {
            let m = format!("epoch {:?} is not the expected {want:?}", e.epoch);
            self.bad.insert(*id, m.clone());
            return Err(m);
        }
        let signer = match pvm::signer(&e, &self.chain.0) {
            Ok(s) => s,
            Err(x) => {
                self.bad.insert(*id, x.clone());
                return Err(x);
            }
        };
        slow_step("c.check.parse_signer", t1);
        let t2 = Instant::now();
        let slot = pvm::slot(p.ts, b.ts);
        let expected = self.pc.proposer(self.chain.0, p.ph, b.height, slot);
        slow_step("c.check.proposer", t2);
        match (signer, expected) {
            (Some(s), Some(x)) if s == x.0 => {}
            (Some(s), Some(x)) => {
                let x = format!("signer {} is not the slot {slot} proposer {}", NodeId(s), NodeId(x.0));
                self.bad.insert(*id, x.clone());
                return Err(x);
            }
            (None, None) if self.pc.validators(p.ph).is_some_and(|v| v.validators.is_empty()) => {}
            (None, _) => {
                self.bad.insert(*id, "unsigned block".into());
                return Err("unsigned block".into());
            }
            (Some(_), None) => return Err(format!("no proposer known for P height {}", p.ph)),
        }
        let archive = self.shared.archive().map(|_| ArchiveMeta {
            raw: b.raw.clone(), parent_p_height: p.ph, parent_time_s: p.ts,
            validators: self.pc.validators(p.ph),
        });
        let b = self.blocks.get_mut(id).unwrap();
        let blk = blk_of(b, false).inspect_err(|err| { self.bad.insert(*id, err.clone()); })?;
        b.archive = archive;
        let (hash, h, stamp, recv) = (b.eth, b.height, b.stamp_ms, b.recv_ns);
        let now = buddy::clock::wall_ns();
        if self.log && now.saturating_sub(recv) >= 50_000_000 {
            let ms = |a: u64, z: u64| z.saturating_sub(a) as f64 / 1e6;
            println!("LATEVERIFY {h} {} recv->put {:.1} ms put->verify {:.1} ms verify->send {:.1} ms tries {}", short(id), ms(recv, b.put_ns), ms(b.put_ns, b.verify_ns), ms(b.verify_ns, now), b.tries);
        }
        if let Some(o) = &self.shared.observer { o.executing(b.info(false)); }
        let _ = self.out.send(BEv::Block(blk));
        let r = self.wait_verified(hash);
        let done = buddy::clock::wall_ns();
        if self.log {
            println!("NV {h} {hash} stamp_ms {stamp} recv_ns {recv} done_ns {done} {} pvm {}", match &r {
                Ok(()) => "ok".to_string(),
                Err(e) => format!("refused: {e}"),
            }, short(id));
        }
        if let Err(e) = &r {
            // the layers' answers that can change: stall, a resume wait, the end
            let transient = ["stall", "dropped", "layers ended", "no answer"].iter().any(|p| e.starts_with(p));
            if !transient {
                self.refused.insert(hash);
                self.bad.insert(*id, e.clone());
                self.c.refused += 1;
            }
        }
        r
    }

    fn request(&mut self, to: NodeId, req: u32, kind: Kind, id: Id, height: u64) -> bool {
        let t = match kind {
            Kind::Get => self.net.get(to, self.chain, req, REQ_DEADLINE, id),
            Kind::Query => self.net.pull_query(to, self.chain, req, REQ_DEADLINE, id, height),
        };
        if t == 0 {
            self.c.unsendable += 1;
            return false;
        }
        self.reqs.insert((to, req), kind);
        true
    }

    /// The height of a block we hold or accepted (however old), if known.
    pub fn known_height(&self, id: &Id) -> Option<u64> {
        self.blocks.get(id).map(|b| b.height).or_else(|| self.acc.height(id))
    }

    pub(crate) fn apply_p(&mut self, inner: &[u8]) -> pchain::Result<u64> {
        let height = self.pc.apply(inner)?;
        self.recent_p.accepted(Instant::now(), height);
        Ok(height)
    }

    fn forecast(&mut self, changed: bool) {
        let ph = self.pc.height();
        if !changed && self.forecast_at.is_some_and(|(t, prev)| prev == ph && t.elapsed() < Duration::from_millis(250)) {
            return;
        }
        let Some(head) = self.blocks.get(&self.pref) else {
            self.shared.clear_target();
            return;
        };
        let now = Instant::now();
        self.forecast_at = Some((now, ph));
        let child_p_height = self.recent_p.child_height(now, ph, head.ph);
        let current = self.pc.validators(child_p_height);
        let target = current.as_ref().and_then(|_| self.pc.validators(head.ph)).map(|validators| Target {
            head: head.info(false),
            parent_s: head.ts,
            child_p_height,
            delay_ms: head.mde.map_or(1000, min_delay_ms),
            validators,
        });
        *self.shared.target.lock().unwrap() = target.clone();
        let Some(o) = &self.shared.observer else { return };
        if changed { o.preference(head.info(false)); }
        let slots = match (target, current) {
            (Some(target), Some(current)) => target.forecast(self.chain, avanet::now_ns() / 1_000_000, &current),
            _ => Vec::new(),
        };
        o.schedule(Forecast {
            head: head.info(false), parent_time_s: head.ts, parent_p_height: head.ph,
            parent_epoch: head.epoch, p_height: ph, child_p_height, slots,
        });
    }

    fn prune(&mut self) {
        let lo = self.last_acc.1.saturating_sub(KEEP_BELOW);
        let la = self.last_acc.0;
        self.blocks.retain(|id, b| b.height >= lo || *id == la);
    }
}

/// The engine's Put (engine.go:210), and one more step: a Put that answers
/// a Get for another block is a GetFailed there, so a new block it brings is
/// dropped until another Put or Chits names it (sin 2026-12-01: 52 ms with the
/// chain idle). Such a block is handed to the engine again as an unsolicited
/// (gossip) Put, which issues it at once. Returns the block the Get asked for.
/// Who gets a Get for a block we lack: `from` (it named the block or sent its
/// child), the expected proposer, up to two near peers, then random connected
/// validators (`pick(len)`) until four. Only connected peers besides `from`.
fn fetch_peers(from: NodeId, exp0: Option<NodeId>, near: &[NodeId], up: &[NodeId], is_up: impl Fn(&NodeId) -> bool, mut pick: impl FnMut(usize) -> usize) -> Vec<NodeId> {
    let mut to = vec![from];
    if let Some(e) = exp0.filter(|e| *e != from && is_up(e)) {
        to.push(e);
    }
    for n in near.iter().filter(|n| is_up(n) && !to.contains(n)).take(2).copied().collect::<Vec<_>>() {
        to.push(n);
    }
    let mut tries = 0;
    while to.len() < 4 && tries < 10 && !up.is_empty() {
        tries += 1;
        let c = up[pick(up.len())];
        if !to.contains(&c) {
            to.push(c);
        }
    }
    to
}

pub(crate) fn engine_put(e: &mut Engine, env: &mut CEnv, node: snowman::NodeId, req: u32, sb: Option<SBlock>) -> Option<snowman::Id> {
    let other = sb.and_then(|s| e.expected(node, req).filter(|x| *x != s.id));
    e.put(env, node, req, sb);
    let s = sb?;
    other?;
    if env.blocks.get(&aid(&s.id)).is_some_and(|b| b.st == St::Unverified && b.tries == 0) {
        e.put(env, node, u32::MAX, Some(s));
    }
    other
}

impl Env for CEnv {
    fn get_block(&mut self, id: &snowman::Id) -> Option<SBlock> {
        let Some(b) = self.blocks.get(&aid(id)) else {
            // accepted and pruned: decided (height <= last accepted), as the
            // VM's GetBlock of an accepted block; the parent is never read
            let h = self.acc.height(&aid(id)).filter(|h| *h < self.last_acc.1)?;
            return Some(SBlock { id: *id, parent: snowman::Id([0; 32]), height: h, size: 0 });
        };
        matches!(b.st, St::Verified | St::Accepted).then(|| SBlock { id: *id, parent: sid(b.parent), height: b.height, size: b.raw.len() })
    }
    fn verify(&mut self, blk: &SBlock) -> bool {
        let id = aid(&blk.id);
        // waits for its P height: no check until the P follower gets there
        if self.p_wait.get(&id).is_some_and(|w| w.0 > self.pc.height()) {
            self.c.p_wait_skips += 1;
            return false;
        }
        if let Some(b) = self.blocks.get_mut(&id) {
            b.tries += 1;
            if b.verify_ns == 0 {
                b.verify_ns = buddy::clock::wall_ns();
            }
        }
        let known_bad = self.bad.contains_key(&id);
        match self.check(&id) {
            Ok(()) => {
                self.c.verify_ok += 1;
                if let Some(b) = self.blocks.get_mut(&id) {
                    if b.st == St::Unverified {
                        if let Some(o) = &self.shared.observer { o.verified(b.info(false), true); }
                    }
                    b.st = St::Verified;
                }
                true
            }
            Err(e) => {
                self.c.verify_fail += 1;
                if !known_bad && self.bad.contains_key(&id) {
                    if let (Some(o), Some(b)) = (&self.shared.observer, self.blocks.get(&id)) {
                        o.verified(b.info(false), false);
                    }
                }
                if self.log {
                    let h = self.blocks.get(&id).map_or(0, |b| b.height);
                    println!("VERIFY FAIL {h} {}: {e}", short(&id));
                }
                false
            }
        }
    }
    fn accept(&mut self, id: &snowman::Id) {
        let id = aid(id);
        let Some(b) = self.blocks.get_mut(&id) else { return };
        b.st = St::Accepted;
        let now = buddy::clock::wall_ns();
        self.last_acc = (id, b.height);
        self.c.accepted += 1;
        let h = b.height;
        if self.log {
            println!("NACC {} {} stamp_ms {} acc_ns {now}", b.height, b.eth, b.stamp_ms);
        }
        if let (Some(o), Some(meta)) = (self.shared.archive(), b.archive.take()) {
            o.archive(b.info(false), meta);
        }
        if let Some(o) = &self.shared.observer { o.accepting(b.info(false)); }
        let _ = self.out.send(BEv::Accepted(Acc { height: b.height, hash: b.eth, recv_ns: now, send_ns: now, rx_wall: now }));
        self.acc.insert(&id, h);
        self.prune();
    }
    fn reject(&mut self, id: &snowman::Id) {
        self.c.rejected += 1;
        if let Some(b) = self.blocks.get_mut(&aid(id)) {
            b.archive = None;
            b.st = St::Rejected;
        }
    }
    fn set_preference(&mut self, id: &snowman::Id) {
        let changed = self.pref != aid(id);
        self.pref = aid(id);
        if changed || self.forecast_at.is_none() { self.forecast(changed); }
    }
    fn send_get(&mut self, to: &snowman::NodeId, request_id: u32, block_id: &snowman::Id) {
        self.c.gets += 1;
        if !self.request(anode(to), request_id, Kind::Get, aid(block_id), 0) {
            self.deferred.push_back(Def::GetFailed(*to, request_id));
        }
    }
    fn send_pull_query(&mut self, to: &[snowman::NodeId], request_id: u32, block_id: &snowman::Id, requested_height: u64) {
        for n in to {
            self.c.queries += 1;
            if !self.request(anode(n), request_id, Kind::Query, aid(block_id), requested_height) {
                self.deferred.push_back(Def::QueryFailed(*n, request_id));
            }
        }
    }
    fn sample(&mut self, k: usize) -> Option<Vec<snowman::NodeId>> {
        let v = self.vals();
        sample(&mut self.rng, &v, k).map(|x| x.into_iter().map(snode).collect())
    }
    fn connected_percent(&self) -> f64 {
        let Some(s) = self.pc.validators(self.pc.height()) else { return 0.0 };
        if s.total == 0 {
            return 0.0;
        }
        let c: u64 = s.validators.iter().filter(|(n, _)| self.up.contains(&NodeId(n.0))).map(|v| v.1).sum();
        c as f64 / s.total as f64
    }
    fn sample_connected_validator(&mut self) -> Option<snowman::NodeId> {
        let v: Vec<NodeId> = self.vals().into_iter().map(|x| x.0).filter(|n| self.up.contains(n)).collect();
        if v.is_empty() {
            return None;
        }
        Some(snode(v[self.rng.below(v.len() as u64) as usize]))
    }
}

pub struct Opts {
    pub dir: std::path::PathBuf,
    pub chain: Id,
    /// block puller (the scheduler's queries; off: the engine's polls only)
    pub discovery: bool,
    pub log: bool,
    /// avanet connection log lines
    pub net_log: bool,
    /// one DQ line per puller query answer (about 430 MB a day; off by default)
    pub dq_log: bool,
    /// P snapshot to start from (None: the built-in one of the network of
    /// `chain`, see [`Network::of_chain`])
    pub p_snapshot: Option<Vec<u8>>,
    /// when and to whom (None: [`Aimed`] at 50 ms)
    pub sched: Option<Box<dyn Scheduler>>,
    /// the puller's PullQuery names our last accepted block (true) or our
    /// preferred tip (false, as before)
    pub name_accepted: bool,
    /// the P-Chain beacons (None: 5 sampled from the network's bootstrappers, as
    /// config.go:632 SampleBootstrappers does), weight 1 each (node.go:871)
    pub p_beacons: Option<Vec<NodeId>>,
}

/// The open height the scheduler pulls.
struct Disc {
    tip: Id,
    /// fetches started per block id (first Put wins)
    fetching: HashMap<Id, Instant>,
}

pub struct Follower {
    net: Arc<dyn Wire>,
    rx: Receiver<NEv>,
    cmd: Receiver<Cmd>,
    shared: Arc<Shared>,
    pub env: CEnv,
    engine: Option<Engine>,
    /// the P-Chain: blocks and the second engine
    pub p: PState,
    p_engine: Option<Engine>,
    p_beacons: Vec<NodeId>,
    p_save: Instant,
    saving: Option<std::thread::JoinHandle<()>>,
    weights: Option<BootstrapWeights>,
    o: Opts,
    disc: Option<Disc>,
    bf_req: u32,
    /// when and to whom (see `sched`): the puller thread
    pacer: Arc<Pacer>,
    /// first time a Chits named a block ID we did not hold (NID lines)
    seen_ids: HashMap<Id, u64>,
    rtt_t: Instant,
    want: Vec<NodeId>,
    want_n: usize,
    next_want: Instant,
    /// highest accepted height any peer reported (stats only)
    net_acc: u64,
    /// height layers asked for at the last forced resume (or the first)
    resume: Option<(u64, bool)>,
    started: bool,
    stat_t: Instant,
    stats_t: Instant,
    /// (accepted C height, wall ns it was first seen) for the accept age metric
    m_acc: (u64, u64),
}

impl Follower {
    pub fn new(mut o: Opts, net: Arc<dyn Wire>, rx: Receiver<NEv>, out: Sender<BEv>, vrx: Receiver<(B256, Result<(), String>)>, cmd: Receiver<Cmd>, shared: Arc<Shared>) -> Result<Follower> {
        std::fs::create_dir_all(&o.dir)?;
        *shared.net.lock().unwrap() = Some(net.clone());
        let network = Network::of_chain(&o.chain).ok_or_else(|| anyhow!("unknown C-Chain ID {}", o.chain))?;
        let dir = o.dir.join("pchain");
        let (pc, seed) = match o.p_snapshot.take() {
            Some(snapshot) => PChain::from_snapshot_with_history(&dir, &snapshot),
            None => PChain::open_with_history(&dir, network.snapshot()),
        }.map_err(|e| anyhow!("pchain open: {e}"))?;
        if pc.network().name != network.pchain_name() {
            bail!("P snapshot is for {}, the C-Chain is on {}", pc.network().name, network.pchain_name());
        }
        println!("FOLLOWER node {} P height {} (snapshot), chain {}", net.node_id(), pc.height(), short(&o.chain));
        let weights = match seed {
            Some(seed) if shared.archive().is_some() => {
                Some(BootstrapWeights::from_seed(&pc, seed).ok_or_else(|| anyhow!("incomplete P seed"))?)
            }
            _ => None,
        };
        shared.local.refresh(&pc);
        let mut env = CEnv::new(net.clone(), o.chain, pc, out, vrx, o.log);
        env.shared = shared.clone();
        env.acc = AccIds::open(&o.dir.join(ACC_IDS_FILE), ACC_IDS);
        println!("ACCIDS {} accepted ids from {}", env.acc.len(), ACC_IDS_FILE);
        let sched = o.sched.take().unwrap_or_else(|| Box::new(Aimed::default()));
        println!("PULLER {} name {}", sched.name(), if o.name_accepted { "accepted" } else { "preferred" });
        let pacer = Pacer::new(sched, o.chain, DISC_LO, DISC_HI);
        pacer.start(net.clone());
        *shared.pacer.lock().unwrap() = Some(pacer.clone());
        let mut rng = Rng::from_time();
        let p_beacons = o.p_beacons.clone().unwrap_or_else(|| {
            let all: Vec<NodeId> = network.bootstrappers().into_iter().map(|x| x.0).collect();
            // genesis/bootstrappers.go:45: a uniform sample of 5 without replacement
            let mut idx: Vec<usize> = (0..all.len()).collect();
            let n = 5.min(all.len());
            for i in 0..n {
                let j = i + rng.below((idx.len() - i) as u64) as usize;
                idx.swap(i, j);
            }
            idx[..n].iter().map(|i| all[*i]).collect()
        });
        println!("P beacons: {}", p_beacons.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(" "));
        let mut p = PState::default();
        if let Some(t) = read_p_tip(&o.dir, env.pc.height()).filter(|t| t.inner_id == env.pc.last_id()) {
            p.last_acc = (t.id, t.height);
            p.blocks.insert(t.id, t);
        }
        let _ = rng;
        Ok(Follower {
            net,
            rx,
            cmd,
            shared,
            env,
            engine: None,
            p,
            p_engine: None,
            p_beacons,
            p_save: Instant::now(),
            saving: None,
            weights,
            o,
            disc: None,
            bf_req: BF_LO,
            pacer,
            seen_ids: HashMap::new(),
            rtt_t: Instant::now(),
            want: vec![],
            want_n: 0,
            next_want: Instant::now(),
            net_acc: 0,
            resume: None,
            started: false,
            stat_t: Instant::now(),
            stats_t: Instant::now(),
            m_acc: (0, 0),
        })
    }

    fn up_vals(&self) -> Vec<NodeId> {
        self.env.vals().into_iter().map(|x| x.0).filter(|n| self.env.up.contains(n)).collect()
    }

    /// Grows the wanted peer set: one validator every [`WANT_EVERY`], highest
    /// stake first (avanet paces the dials).
    fn grow_want(&mut self) {
        if Instant::now() < self.next_want {
            return;
        }
        self.next_want = Instant::now() + WANT_EVERY;
        let mut v = self.env.vals();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        // the beacons first (node.go:729 ManuallyTrack), then validators by stake
        let mut ids: Vec<NodeId> = self.p_beacons.clone();
        ids.extend(v.into_iter().map(|x| x.0).filter(|n| !self.p_beacons.contains(n)));
        if ids != self.want {
            self.want = ids;
        }
        if self.want_n < self.want.len() {
            self.want_n += 1;
            self.net.want_peers(&self.want[..self.want_n]);
        }
    }

    fn flush_logs(&mut self) {
        for l in self.p.log.drain(..) {
            println!("{l}");
        }
    }

    /// The main loop (never returns unless the layers end).
    pub fn run(&mut self) -> Result<()> {
        let result = self.follow();
        let stopping = self.shared.stopping();
        if let Some(handle) = self.saving.take() {
            handle.join().map_err(|_| anyhow!("P snapshot writer panicked"))?;
        }
        if stopping {
            if self.engine.is_some() {
                let tip = self.committed_tip()?;
                Self::write_p(&self.env.pc, &self.o.dir, tip)?;
            }
            return Ok(());
        }
        result
    }

    fn follow(&mut self) -> Result<()> {
        let mut next_gossip = Instant::now();
        loop {
            if self.shared.stopping() { return Ok(()) }
            while let Ok(c) = self.cmd.try_recv() {
                match c {
                    Cmd::Resume { from, force } => {
                        if force || (!self.started && self.resume.is_none()) {
                            self.resume = Some((from, force));
                        }
                    }
                }
            }
            if let Some((from, _)) = self.resume.take() {
                self.started = true;
                self.bootstrap(from)?;
            }
            if let Some(e) = self.p.fatal.take() {
                bail!("HARD STOP: {e}");
            }
            match self.rx.recv_timeout(Duration::from_millis(20)) {
                Ok(ev) => self.on_net_timed(ev),
                Err(RecvTimeoutError::Timeout) => {}
                Err(_) => bail!("avanet ended"),
            }
            while let Ok(ev) = self.rx.try_recv() {
                if self.shared.stopping() { return Ok(()) }
                self.on_net_timed(ev);
            }
            self.timers(&mut next_gossip);
        }
    }

    /// `on_net` under the step timer, named by the event.
    fn on_net_timed(&mut self, ev: NEv) {
        let name = ev_name(&ev);
        let t = self.step_start();
        self.on_net(ev);
        self.p_waiters();
        self.step_end(name, t);
    }

    /// A C block named a P height above ours: poll the P engine now (not at
    /// the next 100 ms gossip). Once the P follower reaches a waiting block's
    /// P height, the block goes to the engine again at once.
    fn p_waiters(&mut self) {
        if std::mem::take(&mut self.env.p_nudge) {
            let Follower { p_engine, env, p, .. } = self;
            if let Some(e) = p_engine.as_mut() {
                e.gossip(&mut PEnv { c: env, p });
            }
            self.drain_p_deferred();
        }
        let ready = self.env.p_ready();
        if ready.is_empty() {
            return;
        }
        let now = buddy::clock::wall_ns();
        for (sb, need, since) in ready {
            if self.o.log {
                println!("PWAKE {} {} P height {need} reached after {:.1} ms", sb.height, short(&aid(&sb.id)), now.saturating_sub(since) as f64 / 1e6);
            }
            let Follower { engine, env, .. } = self;
            if let Some(e) = engine.as_mut() {
                // not a requested block: the engine issues it (engine.go Put)
                e.put(env, snowman::NodeId([0; 20]), u32::MAX, Some(sb));
            }
        }
        self.drain_deferred();
    }

    fn step_start(&self) -> (Instant, Duration) {
        (Instant::now(), self.env.verify_wait)
    }

    /// One `SLOWSTEP` line for a follower step over 20 ms, the layers'
    /// execution (`wait_verified`) left out: whatever holds this thread
    /// delays the next block's start.
    fn step_end(&self, name: &str, (t, w): (Instant, Duration)) {
        let waited = self.env.verify_wait - w;
        let own = t.elapsed().saturating_sub(waited);
        if own >= Duration::from_millis(20) {
            println!("SLOWSTEP {name} {:.1} ms verify_wait {:.1} ms", own.as_secs_f64() * 1e3, waited.as_secs_f64() * 1e3);
        }
    }

    fn timers(&mut self, next_gossip: &mut Instant) {
        if self.engine.is_some() { self.env.forecast(false); }
        let t = self.step_start();
        self.grow_want();
        self.step_end("grow_want", t);
        let t = self.step_start();
        self.shared.local.refresh(&self.env.pc);
        self.step_end("local_refresh", t);
        if self.rtt_t.elapsed() >= Duration::from_secs(1) {
            let t = self.step_start();
            self.rtt_t = Instant::now();
            let now = avanet::now_ns();
            let up: Vec<NodeId> = self.env.up.iter().copied().collect();
            let rs: Vec<(NodeId, u64)> = up.into_iter().filter_map(|p| self.net.rtt(&p).map(|r| (p, r))).collect();
            if !rs.is_empty() {
                self.pacer.with(|s| {
                    for (p, r) in rs {
                        s.sched.on_rtt(p, r, now);
                    }
                });
            }
            self.step_end("rtt", t);
        }
        if self.p_save.elapsed() >= Duration::from_secs(3600) {
            let t = self.step_start();
            self.save_p();
            self.step_end("save_p", t);
        }
        let t = self.step_start();
        self.flush_logs();
        self.step_end("flush_logs", t);
        if self.engine.is_some() {
            if Instant::now() >= *next_gossip {
                *next_gossip += Duration::from_millis(100);
                if *next_gossip < Instant::now() {
                    *next_gossip = Instant::now() + Duration::from_millis(100);
                }
                let t = self.step_start();
                let Follower { engine, env, .. } = self;
                engine.as_mut().unwrap().gossip(env);
                self.step_end("c.gossip", t);
                let t = self.step_start();
                self.drain_deferred();
                self.step_end("c.drain_deferred", t);
                let t = self.step_start();
                let Follower { p_engine, env, p, .. } = self;
                if let Some(e) = p_engine.as_mut() {
                    e.gossip(&mut PEnv { c: env, p });
                }
                self.step_end("p.gossip", t);
                let t = self.step_start();
                self.drain_p_deferred();
                self.step_end("p.drain_deferred", t);
            }
            if self.o.discovery {
                let t = self.step_start();
                self.discovery();
                self.step_end("discovery", t);
            }
        }
        if self.stats_t.elapsed() >= Duration::from_secs(1) {
            let t = self.step_start();
            self.stats_t = Instant::now();
            self.env.c.disc_polls = self.pacer.st.lock().unwrap().queries;
            *self.shared.stats.lock().unwrap() = self.env.c.clone();
            let m = Arc::new(self.metrics());
            *self.shared.metrics.lock().unwrap() = m;
            self.step_end("stats", t);
        }
        if self.stat_t.elapsed() >= Duration::from_secs(60) {
            let t = self.step_start();
            self.stat_t = Instant::now();
            let s = self.net.stats();
            let cp = self.env.connected_percent();
            let es = self.engine.as_ref().map(|e| format!("{:?} processing {}", e.stats(), e.consensus().num_processing())).unwrap_or_default();
            let (maxpp, npeers, q, mut late, sname, near) = {
                let mut g = self.pacer.st.lock().unwrap();
                let pp = std::mem::take(&mut g.per_peer);
                let r = (pp.values().max().copied().unwrap_or(0), pp.len(), g.queries, std::mem::take(&mut g.late), g.sched.name(), g.sched.report());
                r
            };
            if !near.is_empty() {
                println!("{near}");
            }
            let n = late.len();
            let (l50, l99, lmax) = quantiles_us(&mut late);
            let (hs, hp, ht, np) = self.shared.local.holds.take();
            println!("LOCALAPI 60s max_hold_ns snap {hs} publish {hp} max_publish_call_ns {ht} heads_published {np}");
            println!("PACER {sname} queries {q} peers_60s {npeers} late_n {n} late_us p50 {l50} p99 {l99} max {lmax}");
            println!(
                "NSTAT up {} connected_stake {:.3} P {} C accepted {} net_acc {} {:?} engine {es} max_req_per_peer_60s {maxpp} dials {} dial_fail {} closes {:?}",
                s.up,
                cp,
                self.env.pc.height(),
                self.env.last_acc.1,
                self.net_acc,
                self.env.c,
                s.dials,
                s.dial_fail,
                s.close_reasons
            );
            self.step_end("nstat", t);
        }
    }

    /// The `/metrics` snapshot (once a second, follower thread, no block-path lock).
    fn metrics(&mut self) -> crate::http::Metrics {
        let now = avanet::now_ns();
        if self.env.last_acc.1 != self.m_acc.0 {
            self.m_acc = (self.env.last_acc.1, now);
        }
        let ph = self.env.pc.height();
        let mut m = crate::http::Metrics { ready: true, p_height: ph, c_accepted_height: self.env.last_acc.1, c_accepted_at_ns: self.m_acc.1, counters: self.env.c.clone(), net: self.net.stats(), ..Default::default() };
        if let Some(s) = self.env.pc.validators(ph) {
            m.validators = s.validators.len() as u64;
            m.total_weight = s.total;
            for (n, w) in &s.validators {
                if self.env.up.contains(&NodeId(n.0)) {
                    m.connected_weight += w;
                    m.peers_up_validators += 1;
                    m.validators_up.push(NodeId(n.0));
                }
            }
        }
        m.peers_up_other = (self.env.up.len() as u64).saturating_sub(m.peers_up_validators);
        m
    }

    fn drain_p_deferred(&mut self) {
        let Follower { p_engine, env, p, .. } = self;
        if let Some(e) = p_engine.as_mut() {
            crate::pengine::drain_deferred(e, env, p);
        }
    }

    /// Saves the P state and the tip envelope (hourly). Only the clone (what
    /// the P verify takes per block) runs here: the 7.6 MB text, its write and
    /// the fsyncs run on a helper (they held the follower 79 to 277 ms). The tip is written after the snapshot it names.
    fn save_p(&mut self) {
        if let Some(prev) = self.saving.take() { let _ = prev.join(); }
        self.p_save = Instant::now();
        let pc = self.env.pc.clone();
        let tip = self.committed_tip();
        let dir = self.o.dir.clone();
        let r = std::thread::Builder::new().name("pchain-save".into()).spawn(move || {
            if let Err(e) = tip.and_then(|tip| Self::write_p(&pc, &dir, tip)) {
                println!("PCHAIN save failed: {e}");
            }
        });
        match r {
            Ok(handle) => self.saving = Some(handle),
            Err(e) => println!("PCHAIN save failed: no thread: {e}"),
        }
    }

    fn committed_tip(&self) -> Result<String> {
        let (height, id) = self.env.pc.committed();
        self.p.blocks.values()
            .find(|b| b.st == PSt::Accepted && b.height == height && b.inner_id == id)
            .map(p_tip_text).ok_or_else(|| anyhow!("missing committed P wrapper at {height}"))
    }

    fn write_p(pc: &PChain, dir: &std::path::Path, tip: String) -> Result<()> {
        use std::io::Write;
        let path = pc.save().map_err(|e| anyhow!("P snapshot: {e}"))?;
        let tmp = dir.join("p-tip.txt.tmp");
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(tip.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(tmp, dir.join("p-tip.txt"))?;
        std::fs::File::open(dir)?.sync_all()?;
        println!("PCHAIN saved height {} to {}", pc.committed().0, path.display());
        Ok(())
    }

    /// A P-Chain message in normal operation (the second engine).
    fn on_p(&mut self, ev: NEv) {
        let Follower { p_engine, env, p, .. } = self;
        if let Some(e) = p_engine.as_mut() {
            crate::pengine::on_event(e, env, p, ev);
            env.forecast(false);
        }
    }

    fn drain_deferred(&mut self) {
        while let Some(d) = self.env.deferred.pop_front() {
            let Follower { engine, env, .. } = self;
            let Some(e) = engine.as_mut() else { continue };
            match d {
                Def::GetFailed(n, r) => e.get_failed(env, n, r),
                Def::QueryFailed(n, r) => e.query_failed(env, n, r),
            }
        }
    }

    fn on_net(&mut self, ev: NEv) {
        match &ev {
            NEv::Chits { chain, .. } | NEv::Put { chain, .. } | NEv::Failed { chain, .. } | NEv::Get { chain, .. } if *chain == P_CHAIN => {
                if matches!(ev, NEv::Get { .. }) {
                    self.env.c.peer_gets += 1;
                }
                return self.on_p(ev);
            }
            _ => {}
        }
        match ev {
            NEv::Up(n) => {
                self.env.up.insert(n);
                self.pacer.with(|s| s.sched.on_up(n));
            }
            NEv::Down(n, reason) => {
                self.env.up.remove(&n);
                self.pacer.with(|s| s.sched.on_down(n));
                self.env.c.downs += 1;
                println!("DOWN {n} {reason}");
            }
            NEv::Get { from, chain, req_id, container_id, .. } => {
                self.env.c.peer_gets += 1;
                if chain == self.o.chain {
                    if let Some(b) = self.env.blocks.get(&container_id).filter(|b| matches!(b.st, St::Verified | St::Accepted)) {
                        let raw = b.raw.clone();
                        if self.net.put(from, chain, req_id, &raw) != 0 {
                            self.env.c.peer_gets_served += 1;
                        }
                    }
                    if self.o.log {
                        let b = self.env.blocks.get(&container_id);
                        println!("PGET {from} {} height {} last_acc {} served {}", short(&container_id), b.map_or(0, |b| b.height), self.env.last_acc.1, b.is_some() as u8);
                    }
                }
            }
            NEv::Chits { from, chain, req_id, preferred, preferred_at_height, accepted, accepted_height, recv_ns, rtt_ns } => {
                if chain != self.o.chain {
                    return;
                }
                self.env.c.chits += 1;
                self.env.reqs.remove(&(from, req_id));
                let now = avanet::now_ns();
                self.net_acc = self.net_acc.max(accepted_height);
                let known_h = self.env.known_height(&preferred_at_height);
                let new_id = !preferred_at_height.is_empty() && known_h.is_none();
                if new_id && !self.seen_ids.contains_key(&preferred_at_height) {
                    self.seen_ids.insert(preferred_at_height, recv_ns);
                    if self.seen_ids.len() > 4096 {
                        let lo = recv_ns.saturating_sub(60_000_000_000);
                        self.seen_ids.retain(|_, t| *t >= lo);
                    }
                    if self.o.log {
                        println!("NID {} recv_ns {recv_ns} from {from} disc {}", short(&preferred_at_height), (DISC_LO..=DISC_HI).contains(&req_id) as u8);
                    }
                }
                if (DISC_LO..=DISC_HI).contains(&req_id) {
                    let q = self.pacer.sent.lock().unwrap().remove(&req_id);
                    let mut named_h = known_h;
                    let mut stale = false;
                    if let Some(q) = q {
                        let hit;
                        (hit, named_h) = disc_answer(q.height, new_id, named_h, accepted_height);
                        stale = new_id && !hit;
                        if self.o.dq_log {
                            // why a peer names an old id: its accepted height, the named
                            // id's height (-1 unknown, in the map or the accepted set),
                            // its full preference
                            let hh = |h: Option<u64>| h.map_or(-1, |h| h as i64);
                            println!(
                                "DQ {} {from} planned {} sent {} recv {recv_ns} rtt {rtt_ns} hit {} {} acc_h {accepted_height} named_h {} map {} pref {} pref_h {}",
                                q.height,
                                q.planned,
                                q.sent,
                                hit as u8,
                                short(&preferred_at_height),
                                hh(known_h),
                                self.env.blocks.contains_key(&preferred_at_height) as u8,
                                short(&preferred),
                                hh(self.env.known_height(&preferred))
                            );
                        }
                        self.pacer.with(|s| {
                            s.sched.on_rtt(from, rtt_ns, now);
                            s.sched.on_answer(from, q.height, hit, named_h, now);
                        });
                    }
                    if !stale {
                        self.disc_chits(from, preferred_at_height);
                    }
                } else {
                    self.pacer.with(|s| s.sched.on_rtt(from, rtt_ns, now));
                    if new_id {
                        self.disc_chits(from, preferred_at_height);
                    }
                }
                let Follower { engine, env, .. } = self;
                let Some(e) = engine.as_mut() else { return };
                if preferred_at_height.is_empty() || accepted.is_empty() {
                    e.query_failed(env, snode(from), req_id);
                } else {
                    e.chits(env, snode(from), req_id, sid(preferred_at_height), sid(accepted), accepted_height);
                }
                self.drain_deferred();
            }
            NEv::Put { from, chain, req_id, block, recv_ns, rtt_ns } => {
                if chain != self.o.chain {
                    return;
                }
                let now = avanet::now_ns();
                self.pacer.with(|s| s.sched.on_rtt(from, rtt_ns, now));
                self.env.c.puts += 1;
                let kind = self.env.reqs.remove(&(from, req_id));
                if self.engine.is_none() {
                    return;
                }
                let t = self.step_start();
                let min_ts = self.env.blocks.get(&self.env.last_acc.0).map_or(0, |b| b.ts);
                let sb = match pvm::parse(&block) {
                    Some(e) if self.env.blocks.contains_key(&Id(e.id)) => {
                        let b = &self.env.blocks[&Id(e.id)];
                        Some(SBlock { id: sid(b.id), parent: sid(b.parent), height: b.height, size: b.raw.len() })
                    }
                    _ => match {
                        // the raw bytes of a Put that is not a proposervm block, for the log
                        let bad = pvm::parse(&block).is_none().then(|| (block.len(), alloy_primitives::hex::encode(&block)));
                        // Announce as soon as the header identifies the block.
                        // Recover senders only if Snowman asks for verification.
                        let min = if self.shared.observer.is_some() { u64::MAX } else { min_ts };
                        (parse_c(block, recv_ns, min), bad)
                    } {
                        (Ok(b), _) => {
                            let s = SBlock { id: sid(b.id), parent: sid(b.parent), height: b.height, size: b.raw.len() };
                            if let Some(o) = &self.shared.observer {
                                if self.env.acc.height(&b.id).is_none() && !self.env.stale.contains(&b.id) {
                                    o.seen(b.info(false));
                                }
                            }
                            if self.o.log && b.ts >= min_ts {
                                // which request brought a new block (engine Get, discovery Get, other)
                                let src = match kind {
                                    Some(Kind::Get) => "engine",
                                    Some(Kind::Query) => "query",
                                    None if (DISC_LO..=DISC_HI).contains(&req_id) => "disc",
                                    None => "other",
                                };
                                println!("NPUT {} {} from {from} req {req_id} src {src} lag {:.2} ms", b.height, short(&b.id), b.put_ns.saturating_sub(recv_ns) as f64 / 1e6);
                            }
                            if b.ts < min_ts {
                                if self.env.stale.len() >= 4096 {
                                    self.env.stale.clear();
                                }
                                self.env.stale.insert(b.id);
                            }
                            self.env.blocks.insert(b.id, b);
                            Some(s)
                        }
                        (Err(e), bad) => {
                            match bad {
                                Some((n, hx)) => println!("PARSE FAIL from {from}: {e} (req {req_id}, {n} bytes: {hx})"),
                                None => println!("PARSE FAIL from {from}: {e} (req {req_id})"),
                            }
                            None
                        }
                    },
                };
                if let Some(d) = self.disc.as_mut() {
                    if let Some(s) = &sb {
                        d.fetching.remove(&aid(&s.id));
                    }
                }
                self.step_end("c.put.parse", t);
                let t = self.step_start();
                let Follower { engine, env, .. } = self;
                let e = engine.as_mut().unwrap();
                // the engine's view before the Put of a new block (for PUTHOLD)
                let note = sb.filter(|s| self.o.log && env.blocks.get(&aid(&s.id)).is_some_and(|b| b.st == St::Unverified && b.tries == 0)).map(|s| e.put_note(snode(from), req_id, &s));
                if let Some(x) = engine_put(e, env, snode(from), req_id, sb) {
                    if self.o.log {
                        println!("PUTOTHER {} asked {} from {from} req {req_id}: issued as unsolicited", sb.map_or(0, |s| s.height), short(&aid(&x)));
                    }
                }
                let mut lost_parent = None;
                if let Some(b) = sb.and_then(|s| env.blocks.get(&aid(&s.id))).filter(|b| b.st == St::Unverified && b.tries == 0 && !env.stale.contains(&b.id)) {
                    if !env.blocks.contains_key(&b.parent) {
                        lost_parent = Some(b.parent);
                    }
                    // a new block the engine held back: why (its parent's state in the engine)
                    if self.o.log {
                        let c = e.consensus();
                        let (la, lh) = c.last_accepted();
                        println!("PUTHOLD {} {} parent {} last_acc {lh} {} parent_processing {} engine_req {} before: {}", b.height, short(&b.id), short(&b.parent), short(&aid(&la)), c.is_processing(&sid(b.parent)), e.request_id(), note.as_deref().unwrap_or("-"));
                    }
                }
                // its parent is unknown: fetch it now from the sender and near
                // peers (the engine asks only the sender, then waits 2 s)
                if let Some(p) = lost_parent {
                    self.disc_chits(from, p);
                }
                self.step_end("c.put.engine", t);
                let t = self.step_start();
                self.drain_deferred();
                self.step_end("c.put.drain_deferred", t);
            }
            NEv::Ancestors { .. } | NEv::AcceptedFrontier { .. } | NEv::Accepted { .. } => {}
            NEv::Failed { from, chain, req_id } => {
                if chain != self.o.chain {
                    return;
                }
                if let Some(q) = self.pacer.sent.lock().unwrap().remove(&req_id) {
                    self.env.c.disc_failed += 1;
                    if self.o.dq_log {
                        println!("DQ {} {from} planned {} sent {} recv 0 rtt 0 hit 0 failed", q.height, q.planned, q.sent);
                    }
                }
                let kind = self.env.reqs.remove(&(from, req_id));
                let Follower { engine, env, .. } = self;
                let Some(e) = engine.as_mut() else { return };
                match kind {
                    Some(Kind::Get) => {
                        env.c.get_failed += 1;
                        e.get_failed(env, snode(from), req_id)
                    }
                    Some(Kind::Query) => {
                        env.c.query_failed += 1;
                        e.query_failed(env, snode(from), req_id)
                    }
                    None => {}
                }
                self.drain_deferred();
            }
            NEv::Pushed { .. } | NEv::AppGossip { .. } => {}
        }
    }

    // ---------- block puller: the scheduler's actions ----------

    /// The tip the puller aims past: the preferred (highest verified) block.
    fn disc_tip(&self) -> Option<&CB> {
        self.env.blocks.get(&self.env.pref).filter(|b| matches!(b.st, St::Verified | St::Accepted))
    }

    /// The scheduler pulls on top of the preferred head.
    fn discovery(&mut self) {
        let Some(tip) = self.disc_tip() else { return };
        let (tid, th, tms, tph, tph_ts, tmde) = (tip.id, tip.height, tip.stamp_ms, tip.ph, tip.ts, tip.mde);
        let head = (tip.eth, tip.ts, tip.recv_ns, tip.st == St::Accepted);
        let now = avanet::now_ns();
        if self.disc.as_ref().is_none_or(|d| d.tip != tid) {
            // Go buddy: next = nil when the stamp is 0 or the order fails (P height unknown)
            let next: Option<Vec<String>> = (head.1 != 0 && self.env.pc.validators(tph).is_some())
                .then(|| (0..5).map(|s| self.env.pc.proposer(self.o.chain.0, tph, th + 1, s).map(|n| NodeId(n.0).to_string()).unwrap_or_default()).collect());
            self.shared.local.publish(crate::localapi::head_json(th, &format!("{:#x}", head.0), &tid.to_string(), head.1 * 1_000_000_000, tms, tph, head.2, head.3, next.as_deref()));
            let proposers: Vec<NodeId> = (0..SLOTS).filter_map(|s| self.env.pc.proposer(self.o.chain.0, tph, th + 1, s)).map(|n| NodeId(n.0)).collect();
            // the slot from the PARENT (our tip): proposervm time, C header
            // time and its ACP-226 delay
            let slot = Slot { height: th + 1, parent_pvm_time_s: tph_ts, parent_time_ms: tms, min_delay_ms: tmde.map_or(0, min_delay_ms), proposers: proposers.iter().map(|n| n.0).collect() };
            let name = if self.o.name_accepted { self.env.last_acc.0 } else { tid };
            self.pacer.with(|s| {
                s.sched.on_block(slot, now);
                s.name = name;
                s.paused = false;
            });
            self.disc = Some(Disc { tip: tid, fetching: HashMap::new() });
        }
    }

    /// Any Chits, or a held child, naming a block we lack: Get it at once
    /// from `fetch_peers`. Again after 250 ms if no Put came (was 1 s, and
    /// only for discovery Chits; the engine's one Get to one peer waited up
    /// to its 2 s deadline: ash 2026-12-02 06:35 JST, 1.7 s).
    fn disc_chits(&mut self, from: NodeId, pref: Id) {
        if pref.is_empty() || self.env.known_height(&pref).is_some() || self.env.stale.contains(&pref) {
            return;
        }
        let Some(d) = self.disc.as_mut() else { return };
        if d.fetching.get(&pref).is_some_and(|t| t.elapsed() < Duration::from_millis(250)) {
            return;
        }
        d.fetching.insert(pref, Instant::now());
        let exp0 = self.shared.target.lock().unwrap().as_ref().and_then(|t| t.next(self.o.chain, avanet::now_ns() / 1_000_000)).map(|s| NodeId(s.proposer));
        let near = self.pacer.st.lock().unwrap().sched.near();
        let up = self.up_vals();
        let Follower { env, .. } = self;
        let to = fetch_peers(from, exp0, &near, &up, |p| env.up.contains(p), |n| env.rng.below(n as u64) as usize);
        for p in to {
            let r = self.pacer.next_req();
            if self.net.get(p, self.o.chain, r, REQ_DEADLINE, pref) != 0 {
                self.env.c.disc_gets += 1;
            }
        }
    }

    // ---------- backfill ----------

    fn next_bf_req(&mut self) -> u32 {
        self.bf_req = if self.bf_req == u32::MAX { BF_LO } else { self.bf_req + 1 };
        self.bf_req
    }

    /// Waits for network events until `f` returns Some, handling the others
    /// (P, Gets, up/down). Gives up after `timeout`.
    fn wait_for<T>(&mut self, timeout: Duration, mut f: impl FnMut(&mut Self, &NEv) -> Option<T>) -> Option<T> {
        let t = Instant::now();
        while !self.shared.stopping() && t.elapsed() < timeout {
            let ev = match self.rx.recv_timeout(Duration::from_millis(20)) {
                Ok(e) => e,
                Err(RecvTimeoutError::Timeout) => {
                    self.grow_want();
                    self.flush_logs();
                    continue;
                }
                Err(_) => return None,
            };
            if let Some(x) = f(self, &ev) {
                return Some(x);
            }
            match ev {
                NEv::Chits { chain, .. } | NEv::Put { chain, .. } | NEv::Failed { chain, .. } if chain == self.o.chain => {}
                e => self.on_net(e),
            }
        }
        None
    }

    // A large replay can run for hours without a single verification timeout.
    fn drain_bootstrap(&mut self) -> Result<()> {
        while let Ok(ev) = self.rx.try_recv() {
            ensure!(!self.shared.stopping(), "follower stopped");
            match ev {
                NEv::Chits { chain, .. } | NEv::Put { chain, .. } | NEv::Failed { chain, .. } if chain == self.o.chain => {}
                e => self.on_net(e),
            }
        }
        self.flush_logs();
        Ok(())
    }

    /// StartupTracker (chains/manager.go:1342, tracker/startup.go): the
    /// bootstrap starts once beacons with (3 * weight + 3) / 4 are connected.
    fn wait_startup(&mut self, beacons: &[(NodeId, u64)], what: &str) {
        let total: u64 = beacons.iter().map(|b| b.1).sum();
        let need = (3 * total as u128 + 3) / 4;
        let t = Instant::now();
        let mut said = false;
        loop {
            if self.shared.stopping() { return }
            let c: u64 = beacons.iter().filter(|b| self.env.up.contains(&b.0)).map(|b| b.1).sum();
            if c as u128 >= need {
                return;
            }
            if !said && t.elapsed() > Duration::from_secs(10) {
                said = true;
                println!("BOOT {what}: waiting for beacons: weight {c} of {total} connected, need {need}");
            }
            self.wait_for(Duration::from_millis(200), |_, _| None::<()>);
        }
    }

    /// Runs one beacon poll (frontier, then the majority) to its result.
    fn run_poll(&mut self, mut poll: BootPoll) -> Result<Vec<Id>> {
        enum B {
            Frontier(NodeId, u32, Id),
            Accepted(NodeId, u32, Vec<Id>),
            Failed(NodeId, u32),
        }
        ensure!(!self.shared.stopping(), "follower stopped");
        poll.start(&*self.net, &mut self.env.rng);
        let t = Instant::now();
        loop {
            ensure!(!self.shared.stopping(), "follower stopped");
            for l in poll.log.drain(..) {
                println!("{l}");
            }
            if let Some(d) = poll.done.take() {
                return Ok(d);
            }
            if t.elapsed() > Duration::from_secs(600) {
                bail!("the bootstrap poll of {} did not finish in 10 min", short(&poll.chain));
            }
            if poll.restart {
                self.wait_for(Duration::from_millis(200), |_, _| None::<()>);
                ensure!(!self.shared.stopping(), "follower stopped");
                poll.start(&*self.net, &mut self.env.rng);
                continue;
            }
            let (chain, lo_hi) = (poll.chain, |r: u32| poll.owns(r));
            let got = self.wait_for(Duration::from_millis(200), |_, ev| match ev {
                NEv::AcceptedFrontier { from, chain: c, req_id, container_id, .. } if *c == chain && lo_hi(*req_id) => Some(B::Frontier(*from, *req_id, *container_id)),
                NEv::Accepted { from, chain: c, req_id, container_ids, .. } if *c == chain && lo_hi(*req_id) => Some(B::Accepted(*from, *req_id, container_ids.clone())),
                NEv::Failed { from, chain: c, req_id } if *c == chain && lo_hi(*req_id) => Some(B::Failed(*from, *req_id)),
                _ => None,
            });
            let rng = &mut self.env.rng;
            match got {
                Some(B::Frontier(f, r, id)) => poll.on_frontier(&*self.net, rng, f, r, Some(id)),
                Some(B::Accepted(f, r, ids)) => poll.on_accepted(&*self.net, rng, f, r, Some(&ids)),
                Some(B::Failed(f, r)) => poll.on_failed(&*self.net, rng, f, r),
                None => {}
            }
        }
    }

    /// One GetAncestors on `chain` to a random connected validator, the
    /// blocks in the answer (empty on a failure).
    fn ancestors(&mut self, chain: Id, want: Id) -> Vec<(Vec<u8>, u64)> {
        let v: Vec<NodeId> = self.up_vals();
        if v.is_empty() {
            self.wait_for(Duration::from_millis(500), |_, _| None::<()>);
            return vec![];
        }
        let peer = v[self.env.rng.below(v.len() as u64) as usize];
        let r = self.next_bf_req();
        if self.net.get_ancestors(peer, chain, r, Duration::from_secs(5), want) == 0 {
            return vec![];
        }
        let got = self.wait_for(Duration::from_secs(6), |_, ev| match ev {
            NEv::Ancestors { chain: c, req_id, blocks, recv_ns, .. } if *c == chain && *req_id == r => Some(blocks.iter().map(|b| (b.clone(), *recv_ns)).collect()),
            NEv::Failed { chain: c, req_id, .. } if *c == chain && *req_id == r => Some(vec![]),
            _ => None,
        });
        got.unwrap_or_default()
    }

    /// The P-Chain bootstrap (bootstrapper.go Start .. tryStartExecuting):
    /// poll the beacons, fetch the ancestry of the accepted blocks down to
    /// our height, apply in height order; start again while a round
    /// executes fewer than half the blocks of the round before (:724).
    fn p_sync(&mut self) -> Result<()> {
        let beacons: Vec<(NodeId, u64)> = self.p_beacons.iter().map(|n| (*n, 1)).collect();
        self.wait_startup(&beacons, "P");
        let mut prev = u64::MAX;
        loop {
            let poll = BootPoll::new(P_CHAIN, beacons.clone(), snowman::DEFAULT_PARAMETERS.k, P_BOOT_LO, P_BOOT_HI);
            let acc = self.run_poll(poll)?;
            let n = self.p_fetch_apply(&acc)?;
            println!("BOOT P executed {n} blocks, P height {} {}", self.env.pc.height(), short(&self.p.last_acc.0));
            self.shared.local.refresh(&self.env.pc);
            let restart = n > 0 && n < prev / 2;
            prev = n;
            if !restart {
                return Ok(());
            }
        }
    }

    /// startSyncing + process + execute for the P-Chain: returns the number
    /// of blocks applied.
    fn p_fetch_apply(&mut self, accepted: &[Id]) -> Result<u64> {
        let base = self.env.pc.height();
        let mut tree: std::collections::BTreeMap<u64, PB> = std::collections::BTreeMap::new();
        for top in accepted {
            if self.p.blocks.get(top).is_some_and(|b| b.st == PSt::Accepted) {
                continue; // VM.GetBlock has it: at or below our last accepted
            }
            let mut want = *top;
            let mut fails = 0u32;
            let mut base_opt = false;
            'walk: loop {
                ensure!(!self.shared.stopping(), "follower stopped");
                if fails >= 100 {
                    bail!("P bootstrap: 100 failed GetAncestors in a row for {}", short(&want));
                }
                let got = self.ancestors(P_CHAIN, want);
                fails += 1;
                for (raw, _) in got {
                    let Ok(b) = parse_p(raw, None) else { break };
                    if base_opt {
                        // the parent of an option at our height: its time, P height, epoch
                        if let Some(x) = self.p.blocks.get_mut(&self.p.last_acc.0) {
                            if b.id == x.parent {
                                (x.ts, x.ph, x.epoch) = (b.ts, b.ph, b.epoch);
                            }
                        }
                        break 'walk;
                    }
                    if b.id != want {
                        break;
                    }
                    fails = 0;
                    want = b.parent;
                    if b.height <= base {
                        if b.height == base {
                            if b.inner_id != self.env.pc.last_id() {
                                bail!("P bootstrap: the accepted chain has {} at our height {base}, we have {}", hex(&b.inner_id), hex(&self.env.pc.last_id()));
                            }
                            let mut b = b;
                            b.st = PSt::Accepted;
                            self.p.last_acc = (b.id, b.height);
                            base_opt = b.option;
                            self.p.blocks.insert(b.id, b);
                            if base_opt {
                                continue;
                            }
                        }
                        break 'walk;
                    }
                    if tree.contains_key(&b.height) {
                        break 'walk;
                    }
                    tree.insert(b.height, b);
                    if self.p.blocks.get(&want).is_some_and(|x| x.st == PSt::Accepted) {
                        break 'walk;
                    }
                }
            }
        }
        // execute (storage.go execute): ascending height from our last accepted
        let mut n = 0;
        let mut prev: Option<(u64, u64, Option<(u64, u64, i64)>)> = self.p.blocks.get(&self.p.last_acc.0).map(|b| (b.ts, b.ph, b.epoch));
        for (h, mut b) in tree {
            if n % 1024 == 0 { self.drain_bootstrap()?; }
            ensure!(!self.shared.stopping(), "follower stopped");
            if h != self.env.pc.height() + 1 {
                bail!("P bootstrap: gap at {} (have {h})", self.env.pc.height() + 1);
            }
            if b.option {
                if let Some((ts, ph, ep)) = prev {
                    (b.ts, b.ph, b.epoch) = (ts, ph, ep);
                }
            }
            self.env.apply_p(&b.inner).map_err(|e| anyhow!("P bootstrap: block {h} {} does not apply: {e}", short(&b.id)))?;
            if let Some(w) = &mut self.weights {
                if let Some(set) = self.env.pc.validators(h) { w.capture(h, set); }
            }
            prev = Some((b.ts, b.ph, b.epoch));
            b.st = PSt::Accepted;
            self.p.last_acc = (b.id, h);
            self.p.blocks.insert(b.id, b);
            n += 1;
        }
        let la = self.p.last_acc;
        self.p.blocks.retain(|id, b| *id == la.0 || b.height + 64 >= la.1);
        Ok(n)
    }

    /// The C-Chain bootstrap from store height `from`: beacons are the
    /// primary network validators at our P height (chains/manager.go:568),
    /// the same poll and restart rule as the P-Chain; the accepted blocks
    /// and their ancestry down to `from` are executed by the layers as final.
    fn c_sync(&mut self, mut from: u64) -> Result<Fetched> {
        let mut prev = u64::MAX;
        let first_from = from;
        loop {
            let beacons = self.env.vals();
            self.wait_startup(&beacons, "C");
            let poll = BootPoll::new(self.o.chain, beacons, snowman::DEFAULT_PARAMETERS.k, C_BOOT_LO, C_BOOT_HI);
            let acc = self.run_poll(poll)?;
            // the highest accepted block (GetAncestors answers it first)
            let mut top: Option<CB> = None;
            for id in &acc {
                let mut tries = 0;
                let b = loop {
                    ensure!(!self.shared.stopping(), "follower stopped");
                    let got = self.ancestors(self.o.chain, *id);
                    if let Some(b) = got.into_iter().next().and_then(|(raw, t)| parse_c(raw, t, 0).ok()).filter(|b| b.id == *id) {
                        break b;
                    }
                    tries += 1;
                    if tries >= 30 {
                        bail!("C bootstrap: no peer gave accepted block {}", short(id));
                    }
                };
                if top.as_ref().is_none_or(|t| b.height > t.height) {
                    top = Some(b);
                }
            }
            let top = top.ok_or_else(|| anyhow!("C bootstrap: empty accepted set"))?;
            if top.height + 1 < from {
                bail!("network accepted tip {} is below the resume height {from}", top.height);
            }
            self.net_acc = self.net_acc.max(top.height);
            println!("BACKFILL tip: accepted {} {} (beacon majority)", top.height, short(&top.id));
            let (tid, th) = (top.id, top.height);
            let low = if self.weights.is_some() { from.saturating_sub(1) } else { from };
            let blocks = self.fetch_back(tid, th, low.max(1), NodeId([0; 20]))?;
            if self.weights.is_some() && top.ph > self.env.pc.height() {
                self.p_sync()?;
            }
            if prev == u64::MAX {
                // the stream starts with the first block: the wait for the beacons,
                // the poll and the fetch send nothing, and the layers' idle limit
                // must not count that silence (a resubscribe from the old height
                // would bootstrap a second time; a Go node bootstraps once)
                let _ = self.env.out.send(BEv::Connected { n: self.env.c.backfills, from: Some(first_from) });
            }
            let n = self.execute_final(&blocks, from, th)?;
            from = th + 1;
            println!("BOOT C executed {n} blocks, tip {th}");
            let restart = n > 0 && n < prev / 2;
            prev = n;
            if !restart {
                return Ok(blocks);
            }
            drop(blocks);
            std::fs::remove_file(self.o.dir.join(BACKFILL_FILE))?;
        }
    }

    /// The stock order: P bootstrap, C bootstrap, P again (the P-Chain keeps
    /// restarting while the subnet syncs, bootstrapper.go:739), then both
    /// engines in normal operation.
    fn bootstrap(&mut self, from: u64) -> Result<()> {
        self.pacer.with(|s| s.paused = true);
        self.env.forecast_at = None;
        self.shared.clear_target();
        if self.shared.archive().is_some() && self.weights.is_none() {
            self.weights = Some(BootstrapWeights::new(&self.env.pc).ok_or_else(|| anyhow!("incomplete P seed"))?);
        }
        self.engine = None;
        self.p_engine = None;
        self.disc = None;
        self.env.c.backfills += 1;
        self.p_sync()?;
        let fetched = self.c_sync(from)?;
        self.weights = None;
        self.p_sync()?;
        self.save_p();
        // P engine at the P last accepted
        let vals: Vec<snowman::NodeId> = self.env.vals().into_iter().map(|x| snode(x.0)).collect();
        let (pid, ph) = self.p.last_acc;
        if !self.p.blocks.contains_key(&pid) {
            bail!("P bootstrap left no last accepted block");
        }
        let preq = 0x4000_0000 + self.env.rng.below(0x1000_0000) as u32;
        let Follower { env, p, .. } = self;
        let pe = Engine::start(&mut PEnv { c: env, p }, snowman::DEFAULT_PARAMETERS, (sid(pid), ph), preq, vals.clone()).map_err(|e| anyhow!("P engine: {e:?}"))?;
        self.p_engine = Some(pe);
        println!("P ENGINE start at {ph} {}", short(&pid));
        // every fetched block is accepted: old ids peers name are never new
        for i in (0..fetched.idx.len()).rev() {
            ensure!(!self.shared.stopping(), "follower stopped");
            let (h, id) = fetched.id(i)?;
            self.env.acc.insert(&id, h);
        }
        // C engine at the C last accepted, the blocks below it from the file
        let mut blocks = Vec::with_capacity(KEEP_BELOW as usize + 1);
        for i in 0..fetched.idx.len().min(KEEP_BELOW as usize + 1) {
            let mut b = fetched.read(i)?;
            b.st = St::Accepted;
            blocks.push(b);
        }
        blocks.reverse();
        let top = blocks.pop().unwrap();
        let (tid, th) = (top.id, top.height);
        self.env.blocks.clear();
        self.env.reqs.clear();
        self.env.deferred.clear();
        for b in blocks.into_iter().rev().take(KEEP_BELOW as usize) {
            self.env.blocks.insert(b.id, b);
        }
        self.env.blocks.insert(tid, top);
        self.env.last_acc = (tid, th);
        let start_req = self.engine_req_start();
        let e = Engine::start(&mut self.env, snowman::DEFAULT_PARAMETERS, (sid(tid), th), start_req, vals).map_err(|e| anyhow!("engine: {e:?}"))?;
        self.engine = Some(e);
        println!("ENGINE start at {th} {} (P height {})", short(&tid), self.env.pc.height());
        drop(fetched);
        let _ = std::fs::remove_file(self.o.dir.join(BACKFILL_FILE));
        Ok(())
    }

    /// Walks GetAncestors back from `top` until height `from` (all parsed, the
    /// pvm parent links and the inner parent hashes checked); the containers
    /// go to [`BACKFILL_FILE`], RAM keeps their offsets.
    fn fetch_back(&mut self, top: Id, top_h: u64, from: u64, hint: NodeId) -> Result<Fetched> {
        use std::io::Write;
        let path = self.o.dir.join(BACKFILL_FILE);
        let mut file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path).map_err(|e| anyhow!("{}: {e}", path.display()))?;
        let mut saved = Fetched::resume(&mut file, from, top_h)?;
        let mut pos = file.metadata()?.len();
        let mut w = std::io::BufWriter::with_capacity(1 << 20, &file);
        let mut idx: Vec<(u64, u64)> = vec![];
        let mut reused = 0;
        // the lowest block so far: (height, inner parent hash)
        let mut low: Option<(u64, B256)> = None;
        let mut want = top;
        let mut fails = 0;
        let mut peer = hint;
        let t0 = Instant::now();
        while low.map_or(true, |l| l.0 > from) {
            ensure!(!self.shared.stopping(), "follower stopped");
            if fails >= 100 {
                bail!("backfill: 100 failed GetAncestors in a row at {}", short(&want));
            }
            let next = low.map_or(top_h, |(h, _)| h - 1);
            let (blocks, recv_ns, cached) = if saved.last().is_some_and(|&(h, _)| h == next) {
                let (_, off) = saved.pop().unwrap();
                let (height, raw) = Fetched::record(&file, off)?;
                ensure!(height == next, "backfill cache changed at {next}");
                (vec![raw], buddy::clock::wall_ns(), Some(off))
            } else {
                if !self.env.up.contains(&peer) || fails > 0 {
                    // A connected validator may only have recent wrappers.
                    let mut v = self.up_vals();
                    ensure!(!v.is_empty(), "backfill: no connected validator");
                    v.sort_by_key(|p| self.net.rtt(p).unwrap_or(u64::MAX));
                    let n = if fails < 10 { v.len().min(24) } else { v.len() };
                    peer = v[self.env.rng.below(n as u64) as usize];
                }
                let r = self.next_bf_req();
                if self.net.get_ancestors(peer, self.o.chain, r, Duration::from_secs(5), want) == 0 {
                    fails += 1;
                    continue;
                }
                let requested = self.o.chain;
                let got = self.wait_for(Duration::from_secs(6), |_, ev| match ev {
                    NEv::Ancestors { from, chain, req_id, blocks, recv_ns, .. } if *from == peer && *chain == requested && *req_id == r => Some(Some((blocks.clone(), *recv_ns))),
                    NEv::Failed { from, chain, req_id } if *from == peer && *chain == requested && *req_id == r => Some(None),
                    _ => None,
                });
                let Some(Some((blocks, recv_ns))) = got else {
                    fails += 1;
                    continue;
                };
                (blocks, recv_ns, None)
            };
            let mut progressed = false;
            for raw in blocks {
                // Sender recovery happens once, in forward execution.
                let b = match parse_c(raw, recv_ns, u64::MAX) {
                    Ok(b) => b,
                    Err(e) => bail!("backfill: block below {} does not parse: {e}", short(&want)),
                };
                if b.id != want {
                    bail!("backfill: got {} where {} was expected (hash chain broken)", short(&b.id), short(&want));
                }
                if let Some((lh, lp)) = low {
                    if lp != b.eth || lh != b.height + 1 {
                        bail!("backfill: inner parent of {lh} does not match block {}", b.height);
                    }
                }
                if low.is_none() && b.height != top_h {
                    bail!("backfill: tip height {} != reported {top_h}", b.height);
                }
                want = b.parent;
                let h = b.height;
                low = Some((h, b.eth_parent));
                if let Some(off) = cached {
                    idx.push((off, recv_ns));
                    reused += 1;
                } else {
                    w.write_all(&h.to_le_bytes())?;
                    w.write_all(&(b.raw.len() as u32).to_le_bytes())?;
                    w.write_all(&b.raw)?;
                    idx.push((pos, recv_ns));
                    pos += 12 + b.raw.len() as u64;
                }
                progressed = true;
                if idx.len() % 100_000 == 0 {
                    self.drain_bootstrap()?;
                    println!("BACKFILL height {h}, {} fetched, {reused} reused", idx.len() - reused);
                }
                if h <= from || saved.last().is_some_and(|&(n, _)| h - 1 == n) {
                    break;
                }
            }
            if progressed {
                fails = 0;
            } else {
                fails += 1;
            }
        }
        w.flush()?;
        drop(w);
        let n = idx.len();
        let secs = t0.elapsed().as_secs_f64();
        println!("BACKFILL fetched {n} blocks {}..{top_h}, {reused} reused in {secs:.2} s ({:.0} blocks/s, {} MB to {BACKFILL_FILE})", low.map_or(0, |l| l.0), n as f64 / secs.max(1e-9), pos >> 20);
        Ok(Fetched { file, idx })
    }

    /// Sends the fetched blocks from height `from` to the layers as final,
    /// lowest first, at most [`BF_WINDOW`] unanswered, and waits until they
    /// executed the last one; returns how many were sent.
    fn execute_final(&mut self, blocks: &Fetched, from: u64, tip_h: u64) -> Result<u64> {
        let mut open: HashSet<B256> = HashSet::new();
        let mut n = 0;
        let mut t = Instant::now();
        let mut previous = None;
        for i in (0..blocks.idx.len()).rev() {
            ensure!(!self.shared.stopping(), "follower stopped");
            if i % 1024 == 0 { self.drain_bootstrap()?; }
            let mut b = blocks.read(i)?;
            let parent = previous.replace((b.ph, b.ts));
            b.st = St::Accepted;
            if b.height < from {
                continue;
            }
            let h = b.height;
            if let Some(o) = &self.shared.observer {
                let info = b.info(true);
                o.seen(info);
                if o.wants_archive() {
                    let (parent_p_height, parent_time_s) = parent.unwrap_or_default();
                    let validators = self.weights.as_mut().and_then(|w| w.at(parent_p_height));
                    if let Some(set) = &validators {
                        // The ProposerVM ID commits to the certificate but excludes
                        // the signature. Check peer-supplied bytes before archiving.
                        let envelope = pvm::parse(&b.raw).ok_or_else(|| anyhow!("malformed wrapper {h}"))?;
                        let signer = pvm::signer(&envelope, &self.o.chain.0);
                        let proposer = set.proposer(self.o.chain.0, h, pvm::slot(parent_time_s, b.ts));
                        if signer != Ok(proposer.map(|p| p.0)) {
                            o.verified(info, false);
                            bail!("backfill: invalid proposer or wrapper signature at {h}");
                        }
                    }
                    o.archive(info, ArchiveMeta { raw: b.raw.clone(), parent_p_height, parent_time_s, validators });
                }
                o.accepting(info);
                o.executing(info);
            }
            let blk = blk_of(&mut b, true).map_err(|e| anyhow!("backfill block {h}: {e}"))?;
            drop(b);
            open.insert(blk.hash);
            let _ = self.env.out.send(BEv::Block(blk));
            n += 1;
            while open.len() >= BF_WINDOW {
                self.bf_answer(&mut open, tip_h, &mut t)?;
            }
        }
        while !open.is_empty() {
            self.bf_answer(&mut open, tip_h, &mut t)?;
        }
        Ok(n)
    }

    /// One wait for a layers' answer to a backfill block; keeps peers going
    /// meanwhile.
    fn bf_answer(&mut self, open: &mut HashSet<B256>, tip_h: u64, t: &mut Instant) -> Result<()> {
        ensure!(!self.shared.stopping(), "follower stopped");
        match self.env.vrx.recv_timeout(Duration::from_millis(50)) {
            Ok((h, r)) => {
                if open.remove(&h) {
                    *t = Instant::now();
                    r.map_err(|e| anyhow!("backfill block {h} through {tip_h}: {e}"))?;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if t.elapsed() > Duration::from_secs(1800) {
                    bail!("layers did not finish the backfill in 30 min");
                }
                self.drain_bootstrap()?;
            }
            Err(_) => bail!("layers ended"),
        }
        Ok(())
    }

    fn engine_req_start(&mut self) -> u32 {
        // the engine counts up from here; keep it below the discovery space
        (self.env.rng.below(0x4000_0000) + 1) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_startup_stake_is_wanted_within_seconds() {
        // mainnet 2026-12-02: the top 97 of 615 validators hold 75% of the stake
        assert!(WANT_EVERY * 615 <= Duration::from_secs(15));
    }

    #[test]
    fn a_stale_peer_naming_a_pruned_id_is_not_a_hit() {
        // h 1000: a peer that accepted 997 names an id we do not know: the new block
        assert_eq!(disc_answer(1000, true, None, 997), (true, None));
        // a known block at or above the height: hit
        assert_eq!(disc_answer(1000, false, Some(1000), 998), (true, Some(1000)));
        // the parent: a miss, the scheduler decides
        assert_eq!(disc_answer(1000, false, Some(999), 998), (false, Some(999)));
        // a peer 3,000 blocks behind names an id pruned from our map: not a hit,
        // and its accepted height marks it as behind (back-off, no fan-out)
        assert_eq!(disc_answer(1000, true, None, 1000 - 3000_u64.min(999)), (false, Some(1)));
        assert_eq!(disc_answer(101_962_779, true, None, 101_959_700), (false, Some(101_959_700)));
    }

    /// A proposervm (type 0) wrapper with no cert and no signature: parse only.
    fn wrap(ts: u64, inner: &[u8]) -> Vec<u8> {
        wrap_ph(ts, 5, inner)
    }

    fn wrap_ph(ts: u64, ph: u64, inner: &[u8]) -> Vec<u8> {
        let mut b = vec![0, 0, 0, 0, 0, 0];
        b.extend_from_slice(&[7; 32]);
        b.extend_from_slice(&ts.to_be_bytes());
        b.extend_from_slice(&ph.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&(inner.len() as u32).to_be_bytes());
        b.extend_from_slice(inner);
        b.extend_from_slice(&0u32.to_be_bytes());
        b
    }

    /// Older than the accepted tip: header only (no tx decode), same fields;
    /// blk_of still decodes it in full.
    #[test]
    fn stale_put_parses_the_header_only() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../sae/testdata/fuji_3ad7a8e.json")).unwrap();
        let h = sae::header::CHeader::from_json(&v).unwrap();
        let raw = wrap(1000, &sae::header::encode_block(&h, &[], 0, &[]));
        let full = parse_c(raw.clone(), 9, 1000).unwrap();
        let mut stale = parse_c(raw, 9, 1001).unwrap();
        assert!(full.cblock.is_some() && stale.cblock.is_none());
        assert_eq!((stale.id, stale.parent, stale.height, stale.ts, stale.ph, stale.eth, stale.eth_parent, stale.stamp_ms, stale.mde), (full.id, full.parent, full.height, full.ts, full.ph, full.eth, full.eth_parent, full.stamp_ms, full.mde));
        assert_eq!(stale.eth, h.hash());
        assert_eq!(blk_of(&mut stale, false).unwrap().hash, h.hash());
    }

    /// A missing block goes at once to the peer that named it, the expected
    /// proposer and the two nearest connected peers (ash 2026-12-02 06:35 JST:
    /// one engine Get to one peer, 1.7 s); random validators fill up to four.
    #[test]
    fn fetch_peers_names_sender_proposer_and_two_near() {
        let n = |b: u8| NodeId([b; 20]);
        let up = [n(1), n(2), n(3), n(4), n(5), n(6)];
        let is_up = |p: &NodeId| up.contains(p);
        let mut i = 0;
        let mut pick = |len: usize| {
            i += 1;
            (i + 3) % len
        };
        // near n(9) is down: skipped; near n(1) is the sender: no repeat
        assert_eq!(fetch_peers(n(1), Some(n(2)), &[n(9), n(1), n(3), n(4)], &up, is_up, &mut pick), vec![n(1), n(2), n(3), n(4)]);
        // no proposer, no near: randoms fill up to four, no repeats
        let v = fetch_peers(n(1), None, &[], &up, is_up, &mut pick);
        assert_eq!(v.len(), 4);
        assert_eq!(v[0], n(1));
        assert!(v.iter().all(|p| up.contains(p)) && v.iter().collect::<HashSet<_>>().len() == 4);
    }

    struct NoWire;
    impl Wire for NoWire {
        fn node_id(&self) -> NodeId {
            NodeId([0; 20])
        }
        fn pull_query(&self, _: NodeId, _: avanet::ChainId, _: u32, _: Duration, _: Id, _: u64) -> u64 {
            0
        }
        fn get(&self, _: NodeId, _: avanet::ChainId, _: u32, _: Duration, _: Id) -> u64 {
            0
        }
        fn get_ancestors(&self, _: NodeId, _: avanet::ChainId, _: u32, _: Duration, _: Id) -> u64 {
            0
        }
        fn put(&self, _: NodeId, _: avanet::ChainId, _: u32, _: &[u8]) -> u64 {
            0
        }
        fn get_accepted_frontier(&self, _: NodeId, _: avanet::ChainId, _: u32, _: Duration) -> u64 {
            0
        }
        fn get_accepted(&self, _: NodeId, _: avanet::ChainId, _: u32, _: Duration, _: &[Id]) -> u64 {
            0
        }
        fn app_gossip(&self, _: &[NodeId], _: avanet::ChainId, _: &[u8]) -> Vec<(NodeId, u64)> {
            vec![]
        }
        fn want_peers(&self, _: &[NodeId]) {}
        fn is_up(&self, _: &NodeId) -> bool {
            true
        }
        fn stats(&self) -> avanet::Stats {
            avanet::Stats::default()
        }
    }

    /// A P state at height `h` with one validator (scripted.rs snapshot format).
    fn p_at(dir: &std::path::Path, h: u64) -> PChain {
        use sha2::{Digest, Sha256};
        let mut s = format!("pchain-snapshot 1\nnetwork fuji\nheight {h}\nblock {}\ntime 1795000000\nsupply 400000000000000000\nstakers 1\n", avanet::ids::cb58_encode(&[1; 32]));
        s.push_str("# kind node tx weight start end reward shares delegatee_reward compound_shares next_period\n");
        s.push_str(&format!("V {} {} 2000000000000 1700000000 1900000000 0 20000 0 - -\n", NodeId([3; 20]), avanet::ids::cb58_encode(&[2; 32])));
        s.push_str("history 0\n");
        let sum: String = Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        s.push_str(&format!("sha256 {sum}\n"));
        let _ = std::fs::remove_dir_all(dir);
        PChain::open(dir, s.as_bytes()).unwrap()
    }

    #[test]
    fn archive_keeps_seed_changes_before_the_live_p_window() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("early-weights-{}", std::process::id()));
        let text = p_at(&dir, 3000).snapshot_text_no_history();
        let node = pchain::NodeId([3; 20]);
        let mut seed = text.split_once("history 0").unwrap().0.to_owned();
        seed.push_str(&format!("history 3 from 1\nH 1 {node} 4\nH 2 {node} 100\nH 2500 {node} 2000000000000\n"));
        seed.push_str(&format!("sha256 {:x}\n", Sha256::digest(seed.as_bytes())));
        let (pc, early) = PChain::from_snapshot_with_history(&dir, seed.as_bytes()).unwrap();
        assert!(pc.validators(1).is_none());
        assert_eq!(pc.validators(pc.oldest_height()).unwrap().weight(&node), 100);
        let mut weights = BootstrapWeights::from_seed(&pc, early.unwrap()).unwrap();
        assert!(weights.at(0).is_none());
        assert_eq!(weights.at(1).unwrap().weight(&node), 4);
        assert_eq!(weights.at(2).unwrap().weight(&node), 100);
        assert_eq!(weights.at(2499).unwrap().weight(&node), 100);
        assert_eq!(weights.at(2500).unwrap(), pc.validators(3000).unwrap());
        assert!(weights.at(3001).is_none());
    }

    fn scripted_opts(dir: std::path::PathBuf) -> Opts {
        let seed = p_at(&dir, 100).snapshot_text().into_bytes();
        Opts {
            dir, chain: Network::Fuji.c_chain(), discovery: false, log: false, net_log: false,
            dq_log: false, p_snapshot: Some(seed), sched: None, name_accepted: true,
            p_beacons: Some(vec![NodeId([3; 20])]),
        }
    }

    #[test]
    fn backfill_rechecks_saved_records_and_discards_a_torn_tail() {
        use std::sync::mpsc::channel;
        let dir = std::env::temp_dir().join(format!("follower-resume-{}", std::process::id()));
        let mut f = Follower::new(scripted_opts(dir.clone()), Arc::new(NoWire), channel().1, channel().0, channel().1, channel().1, Arc::default()).unwrap();
        let v: serde_json::Value = serde_json::from_str(include_str!("../../sae/testdata/fuji_3ad7a8e.json")).unwrap();
        let mut h = sae::header::CHeader::from_json(&v).unwrap();
        let base = h.number;
        let mut data = Vec::new();
        let mut parent = Id([7; 32]);
        for _ in 0..2 {
            let mut raw = wrap_ph(1000, 100, &sae::header::encode_block(&h, &[], 0, &[]));
            raw[6..38].copy_from_slice(&parent.0);
            parent = Id(pvm::parse(&raw).unwrap().id);
            data.extend(h.number.to_le_bytes());
            data.extend((raw.len() as u32).to_le_bytes());
            data.extend(raw);
            h.parent_hash = h.hash();
            h.number += 1;
        }
        let complete = data.len();
        data.extend([4u8; 15]);
        let path = dir.join(BACKFILL_FILE);
        std::fs::write(&path, data).unwrap();
        let hint = NodeId([0; 20]);
        let blocks = f.fetch_back(parent, base + 1, base, hint).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len() as usize, complete);
        assert_eq!(blocks.read(0).unwrap().id, parent);
        assert_eq!(blocks.read(1).unwrap().height, base);
        assert!(f.fetch_back(Id([0; 32]), base + 1, base, hint).is_err());
        f.shared.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn requested_stop_during_bootstrap_joins_without_publishing_a_tip() {
        use node::layers::Feed;
        let dir = std::env::temp_dir().join(format!("follower-stop-{}", std::process::id()));
        let (_tx, rx) = std::sync::mpsc::channel();
        let mut poll = BootPoll::new(P_CHAIN, vec![(NodeId([3; 20]), 1)], 1, P_BOOT_LO, P_BOOT_HI);
        poll.start(&NoWire, &mut Rng::from_time());
        assert!(poll.restart);
        let (mut feed, _, _) = crate::start_on(scripted_opts(dir.clone()), Arc::new(NoWire), rx).unwrap();
        feed.resume(11, false);
        std::thread::sleep(Duration::from_millis(35));
        feed.stop().unwrap();
        assert!(!dir.join("p-tip.txt").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn distinct_wrappers_share_an_inner_hash_and_repeats_are_silent() {
        #[derive(Default)]
        struct Events(std::sync::Mutex<Vec<(&'static str, BlockInfo)>>);
        impl crate::Observer for Events {
            fn seen(&self, b: BlockInfo) { self.0.lock().unwrap().push(("seen", b)); }
            fn verified(&self, b: BlockInfo, ok: bool) {
                assert!(!ok);
                self.0.lock().unwrap().push(("invalid", b));
            }
            fn preference(&self, b: BlockInfo) { self.0.lock().unwrap().push(("preferred", b)); }
        }
        let events = Arc::new(Events::default());
        let shared = Arc::new(Shared { observer: Some(events.clone()), ..Shared::default() });
        let dir = std::env::temp_dir().join(format!("follower-seen-{}", std::process::id()));
        let (_, rx) = std::sync::mpsc::channel();
        let (_, cmd) = std::sync::mpsc::channel();
        let (out, _) = std::sync::mpsc::channel();
        let (_, vrx) = std::sync::mpsc::channel();
        let mut f = Follower::new(scripted_opts(dir.clone()), Arc::new(NoWire), rx, out, vrx, cmd, shared.clone()).unwrap();
        let v: serde_json::Value = serde_json::from_str(include_str!("../../sae/testdata/fuji_3ad7a8e.json")).unwrap();
        let h = sae::header::CHeader::from_json(&v).unwrap();
        let inner = sae::header::encode_block(&h, &[], 0, &[]);
        let mut parent = parse_c(wrap_ph(999, 100, &inner), 9, 0).unwrap();
        (parent.id, parent.height, parent.eth, parent.st) = (Id([7; 32]), h.number - 1, h.parent_hash, St::Accepted);
        let tip = parent.info(false);
        let la = (sid(parent.id), parent.height);
        f.env.last_acc = (parent.id, parent.height);
        f.env.blocks.insert(parent.id, parent);
        f.engine = Some(Engine::start(&mut f.env, snowman::DEFAULT_PARAMETERS, la, 1, vec![snowman::NodeId([3; 20])]).unwrap());
        f.env.set_preference(&la.0);
        let mut expected = vec![("preferred", tip)];
        for ts in [1000, 1001] {
            let raw = wrap_ph(ts, 100, &inner);
            let info = parse_c(raw.clone(), 9, 0).unwrap().info(false);
            expected.extend([("seen", info), ("invalid", info)]);
            for _ in 0..2 {
                f.on_net(NEv::Put { from: NodeId([3; 20]), chain: f.o.chain, req_id: 1, block: raw.clone(), recv_ns: 9, rtt_ns: 0 });
            }
        }
        assert_eq!(*events.0.lock().unwrap(), expected);
        shared.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A C block naming a P height above ours: one check and one VERIFY FAIL,
    /// then every engine retry is refused without a check (no spin) until the
    /// P height is there; the P follower's poll is asked for at once, and the
    /// block is handed back once (`p_ready`).
    #[test]
    fn block_waits_for_its_p_height_without_spinning() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../sae/testdata/fuji_3ad7a8e.json")).unwrap();
        let h = sae::header::CHeader::from_json(&v).unwrap();
        let dir = std::env::temp_dir().join(format!("follower-pwait-{}", std::process::id()));
        let pc = p_at(&dir, 100);
        let (otx, _orx) = std::sync::mpsc::channel();
        let (_vtx, vrx) = std::sync::mpsc::channel();
        let mut env = CEnv::new(Arc::new(NoWire), Id([9; 32]), pc, otx, vrx, false);
        let raw = wrap_ph(1000, 101, &sae::header::encode_block(&h, &[], 0, &[]));
        let child = parse_c(raw.clone(), 9, 0).unwrap();
        let mut parent = parse_c(raw, 9, 0).unwrap();
        (parent.id, parent.height, parent.eth, parent.ph, parent.ts, parent.st) = (child.parent, child.height - 1, child.eth_parent, 100, 999, St::Accepted);
        let sb = SBlock { id: sid(child.id), parent: sid(child.parent), height: child.height, size: child.raw.len() };
        env.blocks.insert(parent.id, parent);
        env.blocks.insert(child.id, child);

        assert!(!env.verify(&sb));
        assert_eq!((env.c.verify_fail, env.c.p_wait_skips), (1, 0));
        assert_eq!(env.p_wait.get(&aid(&sb.id)).map(|w| w.0), Some(101));
        assert!(env.p_nudge, "the P poll is asked for at once");
        for _ in 0..1000 {
            assert!(!env.verify(&sb));
        }
        assert_eq!((env.c.verify_fail, env.c.p_wait_skips), (1, 1000), "retries skip the check");
        assert!(env.p_ready().is_empty(), "P height 101 not there yet");
        assert_eq!(env.blocks[&aid(&sb.id)].tries, 1);

        // the P follower reaches 101 (stands in for an accepted P block)
        env.p_wait.get_mut(&aid(&sb.id)).unwrap().0 = 100;
        let r = env.p_ready();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].0.id, r[0].1), (sb.id, 100));
        assert!(env.p_wait.is_empty() && env.p_ready().is_empty(), "handed back once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An old accepted id pruned from the map (a peer names it): known with
    /// its height, no discovery hit, decided for the engine (no Get); an
    /// unknown id still gets the engine's Get.
    #[test]
    fn an_old_accepted_id_is_known_and_never_fetched() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../sae/testdata/fuji_3ad7a8e.json")).unwrap();
        let h = sae::header::CHeader::from_json(&v).unwrap();
        let dir = std::env::temp_dir().join(format!("follower-accids-{}", std::process::id()));
        let pc = p_at(&dir, 100);
        let (otx, _orx) = std::sync::mpsc::channel();
        let (_vtx, vrx) = std::sync::mpsc::channel();
        let mut env = CEnv::new(Arc::new(NoWire), Id([9; 32]), pc, otx, vrx, false);
        let raw = wrap_ph(1000, 100, &sae::header::encode_block(&h, &[], 0, &[]));
        let mut tip = parse_c(raw, 9, 0).unwrap();
        tip.st = St::Accepted;
        let la = (sid(tip.id), tip.height);
        env.last_acc = (tip.id, tip.height);
        env.blocks.insert(tip.id, tip);
        let old = Id([0x42; 32]);
        env.acc.insert(&old, la.1 - 3054);
        assert_eq!(env.known_height(&old), Some(la.1 - 3054));
        assert_eq!(env.known_height(&Id([0x43; 32])), None);
        // the discovery answer: no hit, it names its real height (a back-off)
        assert_eq!(disc_answer(la.1 + 1, env.known_height(&old).is_none(), env.known_height(&old), la.1), (false, Some(la.1 - 3054)));
        let a = snowman::NodeId([3; 20]);
        let mut e = Engine::start(&mut env, snowman::DEFAULT_PARAMETERS, la, 1, vec![a]).unwrap();
        let gets = env.c.gets;
        e.chits(&mut env, a, 1, sid(old), sid(old), la.1);
        assert_eq!(env.c.gets, gets, "no Get for an old accepted id");
        e.chits(&mut env, a, 2, snowman::Id([0x43; 32]), snowman::Id([0x43; 32]), la.1);
        assert_eq!(env.c.gets, gets + 1, "an unknown id is fetched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Put that answers a Get for another block: the engine drops it
    /// (GetFailed), `engine_put` issues it at once (verify is called).
    #[test]
    fn put_answering_another_get_is_issued_at_once() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../sae/testdata/fuji_3ad7a8e.json")).unwrap();
        let h = sae::header::CHeader::from_json(&v).unwrap();
        let dir = std::env::temp_dir().join(format!("follower-putother-{}", std::process::id()));
        let pc = p_at(&dir, 100);
        let (otx, _orx) = std::sync::mpsc::channel();
        let (_vtx, vrx) = std::sync::mpsc::channel();
        let mut env = CEnv::new(Arc::new(NoWire), Id([9; 32]), pc, otx, vrx, false);
        let raw = wrap_ph(1000, 100, &sae::header::encode_block(&h, &[], 0, &[]));
        let child = parse_c(raw.clone(), 9, 0).unwrap();
        let mut parent = parse_c(raw, 9, 0).unwrap();
        (parent.id, parent.height, parent.eth, parent.ph, parent.ts, parent.st) = (child.parent, child.height - 1, child.eth_parent, 100, 999, St::Accepted);
        let sb = SBlock { id: sid(child.id), parent: sid(child.parent), height: child.height, size: child.raw.len() };
        let la = (sid(parent.id), parent.height);
        env.blocks.insert(parent.id, parent);
        env.blocks.insert(child.id, child);
        let a = snowman::NodeId([3; 20]);
        let mut e = Engine::start(&mut env, snowman::DEFAULT_PARAMETERS, la, 1, vec![a]).unwrap();
        let tries = |env: &CEnv| env.blocks[&aid(&sb.id)].tries;

        // the engine asks peer a for x (a Chits names it); a answers with the child
        let x = snowman::Id([5; 32]);
        e.chits(&mut env, a, 1, x, x, la.1);
        let r = e.request_id();
        assert_eq!(e.expected(a, r), Some(x));
        e.put(&mut env, a, r, Some(sb));
        assert_eq!(tries(&env), 0, "the stock Put drops it");

        let y = snowman::Id([6; 32]);
        e.chits(&mut env, a, 2, y, y, la.1);
        let r = e.request_id();
        assert_eq!(engine_put(&mut e, &mut env, a, r, Some(sb)), Some(y));
        assert_eq!(tries(&env), 1, "issued: verify called once");
        // a Put that answers its own Get is not touched
        assert_eq!(engine_put(&mut e, &mut env, a, 77, Some(sb)), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
