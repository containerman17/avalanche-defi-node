//! scheduler: WHEN and TO WHOM for the block puller and the transaction
//! pusher, from one model of the next block's build time.
//!
//! Pure: no network, no clock, no threads. Time comes in as an argument
//! (ns, the caller's clock, the same clock as the chain stamps: CLOCK_REALTIME).
//! Peers are plain 20-byte node IDs; the scheduler knows no P-Chain and no
//! transport.
//!
//! Build-time model (avalanchego v1.15.3):
//! - The child of a parent may be built when now >= parent C header time (ms)
//!   + the ACP-226 minimum delay read from the PARENT header
//!   (`vms/saevm/cchain/hooks.go:381-385`; the verifier runs the same check,
//!   `hooks.go:99-128`). Call this E.
//! - The slot k proposer may build from parent proposervm time (whole
//!   seconds) + 5 s * k until the next slot starts (`vms/proposervm/vm.go:514-521,578-596`,
//!   `proposer/windower.go:195-235`, verifier `vms/proposervm/block.go:399-436`).
//!   The C-Chain proposervm adds no MinBlkDelay (`chains/manager.go:1178`).
//! - On top, the builder waits for a pending transaction
//!   (`vms/saevm/cchain/vm.go:413-468`), so the build comes at E + d with d >= 0.
//!   The scheduler learns d from the recent blocks (the next `Slot` carries the
//!   parent time, which is the previous block's build time).
//!
//! Use: after every `on_*` or `submit_tx` call, call `next(now)`; then call
//! `next` again at the returned `wake_at` (or at the next event, whichever
//! comes first).

use std::collections::{HashMap, VecDeque};

pub type NodeId = [u8; 20];

const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;
/// proposer.WindowDuration (`vms/proposervm/proposer/windower.go:26`).
pub const WINDOW_NS: u64 = 5 * SEC;

#[derive(Clone, Debug)]
pub struct Config {
    /// Query cap per peer, any 1 s window.
    pub peer_qps: usize,
    /// Query cap over all peers, any 1 s window.
    pub total_qps: usize,
    /// Landing offsets of the burst at a proposer, after the slot's earliest
    /// build time plus the learned low quantile of the extra wait.
    pub burst_ns: Vec<u64>,
    /// After the burst: one landing at the slot's proposer every tail_ns until
    /// the slot ends.
    pub tail_ns: u64,
    /// Number of near peers (lowest round trip) for the fallback.
    pub near: usize,
    /// Fallback when the slot's proposer is up: first landing this long after
    /// the earliest build, then one every fallback_ns, rotating over the near peers.
    pub fallback_start_ns: u64,
    pub fallback_ns: u64,
    /// Fallback when the slot's proposer is not up (it cannot be asked).
    pub fallback_down_start_ns: u64,
    pub fallback_down_ns: u64,
    /// After the last slot with a known proposer, or after a found block that
    /// never came: one query every stall_ns to a near peer.
    pub stall_ns: u64,
    /// A Chits named the new block: hold the puller this long for on_block.
    pub found_hold_ns: u64,
    /// Round trip assumed for a peer with no sample.
    pub default_rtt_ns: u64,
    /// Number of recent extra waits kept.
    pub history: usize,
    /// Back-off of a peer that is behind: base, doubled per new penalty, capped.
    pub behind_base_ns: u64,
    pub behind_cap_ns: u64,
    /// A miss whose query landed this long after the block's build (header
    /// time), or behind_hit_grace after the landing of another peer's query
    /// that found the block, is a strike; behind_misses strikes in a row (no
    /// hit in between) are a penalty.
    pub behind_grace_ns: u64,
    pub behind_hit_grace_ns: u64,
    pub behind_misses: u32,
    /// Near fallback ranking: score = availability delay (how long after the
    /// build the peer has the block, learned from answers) + one-way delay.
    /// No history = neutral; a miss after the build at offset y raises the
    /// estimate to y + miss_step, a strike-type miss (see behind_*) or a Chits
    /// that names an older block at least doubles it (named: at least
    /// avail_named); a hit at offset x lowers it to x. Old history decays toward
    /// neutral with avail_half_life, so a recovered peer comes back.
    pub avail_neutral_ns: u64,
    pub avail_miss_step_ns: u64,
    pub avail_named_ns: u64,
    pub avail_cap_ns: u64,
    pub avail_half_life_ns: u64,
    /// Every explore_every-th near fallback query goes to the up peer outside
    /// the near set with the oldest last query (0 = off).
    pub explore_every: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            peer_qps: 50,
            total_qps: 300,
            burst_ns: vec![1 * MS, 4 * MS, 8 * MS, 13 * MS],
            tail_ns: 30 * MS,
            near: 3,
            fallback_start_ns: 150 * MS,
            fallback_ns: 200 * MS,
            fallback_down_start_ns: 20 * MS,
            fallback_down_ns: 20 * MS,
            stall_ns: 250 * MS,
            found_hold_ns: SEC,
            default_rtt_ns: 100 * MS,
            history: 512,
            behind_base_ns: SEC,
            behind_cap_ns: 32 * SEC,
            behind_grace_ns: 250 * MS,
            behind_hit_grace_ns: 20 * MS,
            behind_misses: 2,
            avail_neutral_ns: 25 * MS,
            avail_miss_step_ns: 10 * MS,
            avail_named_ns: 500 * MS,
            avail_cap_ns: 10 * SEC,
            avail_half_life_ns: 300 * SEC,
            explore_every: 10,
        }
    }
}

/// The next block to come: its height and what its parent says about when it
/// can be built and by whom.
#[derive(Clone, Debug, PartialEq)]
pub struct Slot {
    /// Height of the block to come (parent height + 1).
    pub height: u64,
    /// Parent proposervm time stamp, whole seconds (the slot borders).
    pub parent_pvm_time_s: u64,
    /// Parent C-Chain header TimeMilliseconds (its build time).
    pub parent_time_ms: u64,
    /// ACP-226 minimum delay from the parent header (0 if unknown: the
    /// learned extra wait then holds the whole spacing).
    pub min_delay_ms: u64,
    /// Expected proposer by slot, slot 0 first; as many as the caller gives.
    pub proposers: Vec<NodeId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Query { peer: NodeId, height: u64 },
    PushTx { peer: NodeId, tx_id: u64 },
    /// The proposer this tx should go to is not up (or there is no plan:
    /// proposer all zero). The tx also goes to a near peer (validators gossip
    /// txs) and, if no block comes, to the next slot's proposer; the caller decides.
    TxNoRoute { tx_id: u64, proposer: NodeId },
}

/// Build-time estimate for the planned height, caller's clock, ns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Estimate {
    pub height: u64,
    /// Earliest legal build time of the first possible slot.
    pub earliest_ns: u64,
    /// earliest + learned extra-wait quantiles.
    pub p10_ns: u64,
    pub p50_ns: u64,
    pub p90_ns: u64,
    /// End of slot 0 (start of slot 1).
    pub slot1_ns: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub queries: u64,
    /// Queries that were due but dropped by a budget cap.
    pub dropped: u64,
    pub pushes: u64,
    /// Penalties given to peers that are behind.
    pub backoffs: u64,
    /// Txs dropped by tx_landed while sends were still planned.
    pub landed: u64,
}

#[derive(Clone, Debug, Default)]
struct Peer {
    up: bool,
    srtt: Option<u64>,
    rttvar: u64,
    sent: VecDeque<u64>,
    /// Behind: no puller queries until back_until.
    back_n: u32,
    back_until: u64,
    strikes: u32,
    /// Availability delay estimate (ns after the build) and its update time.
    avail: Option<(u64, u64)>,
    /// Last admitted query (exploration picks the oldest).
    last_q: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Proposer(usize),
    Near,
}

#[derive(Clone, Debug)]
struct Stream {
    kind: Kind,
    /// Next landing time; u64::MAX = done.
    land: u64,
    /// Index of the next landing in the burst (then tail).
    j: usize,
    rr: usize,
}

#[derive(Clone, Debug)]
struct Plan {
    slot: Slot,
    /// Earliest build per slot: S_k = max(E, W_k); u64::MAX when slot k cannot build.
    s: Vec<u64>,
    /// W_k = parent pvm time + 5 s * k, k = 0..=len(proposers).
    w: Vec<u64>,
    /// Learned extra-wait quantiles when the plan was made.
    q10: u64,
    q50: u64,
    q90: u64,
    found_at: Option<u64>,
    streams: Vec<Stream>,
    /// Misses at this height: (peer, estimated landing time of the query).
    misses: Vec<(NodeId, u64)>,
    /// Earliest estimated landing of a query that found the block at this height.
    first_hit_land: Option<u64>,
    /// Hits at this height: (peer, estimated landing time of the query).
    hits: Vec<(NodeId, u64)>,
}

#[derive(Clone, Debug)]
struct Tx {
    id: u64,
    lead: u64,
    /// (peer, send time); removed once sent.
    sends: Vec<(NodeId, u64)>,
    /// Peers already sent to (never twice).
    done: Vec<NodeId>,
    noroute: Option<(NodeId, u64)>,
    /// It could not arrive `lead` before the planned build (or the builder
    /// was not up): it gets one more route on the next height.
    late: bool,
    rerouted: bool,
}

#[derive(Clone, Debug)]
pub struct Scheduler {
    cfg: Config,
    peers: HashMap<NodeId, Peer>,
    total: VecDeque<u64>,
    plan: Option<Plan>,
    /// Recent extra waits d = build - earliest, ns.
    waits: VecDeque<u64>,
    txs: Vec<Tx>,
    stats: Stats,
    /// Latest time given to any call (for the back-off checks).
    now: u64,
    /// (height, build time ns) of the last block whose build time is known.
    /// and the earliest landing of a query that found it.
    last_build: Option<(u64, u64, Option<u64>)>,
}

impl Scheduler {
    pub fn new(cfg: Config) -> Self {
        Scheduler { cfg, peers: HashMap::new(), total: VecDeque::new(), plan: None, waits: VecDeque::new(), txs: vec![], stats: Stats::default(), now: 0, last_build: None }
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn on_up(&mut self, peer: NodeId) {
        self.peers.entry(peer).or_default().up = true;
    }

    pub fn on_down(&mut self, peer: NodeId) {
        self.peers.entry(peer).or_default().up = false;
    }

    /// A round trip sample (kernel TCP round trip or request-to-answer time).
    /// Smoothed as TCP does (RFC 6298: 1/8 and 1/4).
    pub fn on_rtt(&mut self, peer: NodeId, rtt_ns: u64, now_ns: u64) {
        self.now = self.now.max(now_ns);
        let p = self.peers.entry(peer).or_default();
        match p.srtt {
            None => {
                p.srtt = Some(rtt_ns);
                p.rttvar = rtt_ns / 2;
            }
            Some(s) => {
                p.rttvar = (3 * p.rttvar + s.abs_diff(rtt_ns)) / 4;
                p.srtt = Some((7 * s + rtt_ns) / 8);
            }
        }
    }

    /// New tip seen: plan the next height. A lower height than the plan is
    /// ignored; the same height again (a second block at the parent height,
    /// the caller's preference changed) replaces the plan.
    pub fn on_block(&mut self, slot: Slot, now_ns: u64) {
        self.now = self.now.max(now_ns);
        let (mut keep_misses, mut keep_hit, mut keep_hits) = (vec![], None, vec![]);
        if let Some(p) = self.plan.take() {
            if slot.height < p.slot.height {
                self.plan = Some(p);
                return;
            }
            if slot.height == p.slot.height {
                keep_misses = p.misses.clone();
                keep_hit = p.first_hit_land;
                keep_hits = p.hits.clone();
            }
            // Learn the extra wait of the block that just became the parent.
            if slot.height == p.slot.height + 1 {
                let b = slot.parent_time_ms * MS;
                self.last_build = Some((p.slot.height, b, p.first_hit_land));
                // Misses that landed well after the build or after another
                // peer had it: strikes.
                // One update per peer and height: its latest miss.
                let mut ms = p.misses.clone();
                ms.sort_unstable_by_key(|m| (m.0, std::cmp::Reverse(m.1)));
                ms.dedup_by_key(|m| m.0);
                for &(peer, land) in &ms {
                    let late = self.late_miss(land, b, p.first_hit_land);
                    self.learn(peer, land as i64 - b as i64, false, late, now_ns);
                    if late {
                        self.strike(peer, now_ns);
                    }
                }
                for &(peer, land) in &p.hits {
                    self.learn(peer, land as i64 - b as i64, true, false, now_ns);
                }
                if slot.parent_pvm_time_s >= p.slot.parent_pvm_time_s {
                    let k = ((slot.parent_pvm_time_s - p.slot.parent_pvm_time_s) / 5) as usize;
                    if let Some(&s) = p.s.get(k).filter(|&&s| s != u64::MAX) {
                        self.waits.push_back(b.saturating_sub(s));
                        if self.waits.len() > self.cfg.history {
                            self.waits.pop_front();
                        }
                    }
                    // The slot k proposer signed it: it is not behind.
                    if let Some(signer) = p.slot.proposers.get(k) {
                        self.clear(signer);
                    }
                }
            }
        }
        let n = slot.proposers.len();
        let e = (slot.parent_time_ms + slot.min_delay_ms) * MS;
        let w: Vec<u64> = (0..=n as u64).map(|k| slot.parent_pvm_time_s * SEC + k * WINDOW_NS).collect();
        let s: Vec<u64> = (0..n).map(|k| if e.max(w[k]) < w[k + 1] { e.max(w[k]) } else { u64::MAX }).collect();
        let (q10, q50, q90) = (self.quantile(0.10), self.quantile(0.50), self.quantile(0.90));
        let mut streams: Vec<Stream> = (0..n).filter(|&k| s[k] != u64::MAX).map(|k| Stream { kind: Kind::Proposer(k), land: s[k] + q10 + self.cfg.burst_ns.first().copied().unwrap_or(0), j: 0, rr: 0 }).collect();
        streams.push(Stream { kind: Kind::Near, land: 0, j: 0, rr: 0 });
        let mut plan = Plan { slot, s, w, q10, q50, q90, found_at: None, streams, misses: keep_misses, first_hit_land: keep_hit, hits: keep_hits };
        let first_near = self.near_land(&plan, None);
        plan.streams.last_mut().unwrap().land = first_near;
        self.plan = Some(plan);
        // A tx already given to the passed height's builder is done (its
        // pending slot-border send is dropped), unless it was late: then it gets
        // one route on the new height. A tx not sent yet moves to the new plan.
        let txs = std::mem::take(&mut self.txs);
        for mut tx in txs {
            if !tx.done.is_empty() {
                if !tx.late || tx.rerouted {
                    continue;
                }
                tx.rerouted = true;
            }
            tx.sends.clear();
            tx.noroute = None;
            self.route(&mut tx, now_ns);
            if !tx.sends.is_empty() || tx.noroute.is_some() {
                self.txs.push(tx);
            }
        }
    }

    /// Result of an earlier Query for `height`: the Chits named a block at
    /// `height` or above (had_block) or not; `named_height` is the height of
    /// the named block when the caller knows it. A found block holds the
    /// puller until on_block (or found_hold).
    ///
    /// Behind: a miss that names a block older than the query's parent
    /// (named_height + 1 < height) is a penalty at once; a miss whose query
    /// landed more than behind_grace after the block's build, or more than
    /// behind_hit_grace after a query to another peer found it, is a strike, and
    /// behind_misses strikes in a row are a penalty. A penalty is a back-off
    /// (behind_base, doubled per penalty, capped at behind_cap): the peer gets
    /// no queries until it ends (tx routes ignore it); one hit, or a block signed
    /// by the peer, clears it.
    pub fn on_answer(&mut self, peer: NodeId, height: u64, had_block: bool, named_height: Option<u64>, now_ns: u64) {
        self.now = self.now.max(now_ns);
        let land = now_ns.saturating_sub(self.ow(&peer));
        if had_block {
            if let Some(p) = &mut self.plan {
                if height >= p.slot.height && p.found_at.is_none() {
                    p.found_at = Some(now_ns);
                }
                if height == p.slot.height {
                    p.first_hit_land = Some(p.first_hit_land.map_or(land, |f| f.min(land)));
                    if p.hits.len() < 1024 {
                        p.hits.push((peer, land));
                    }
                }
                p.misses.retain(|m| m.0 != peer);
            }
            if let Some((_, b, _)) = self.last_build.filter(|l| l.0 == height) {
                self.learn(peer, land as i64 - b as i64, true, false, now_ns);
            }
            self.clear(&peer);
            return;
        }
        if named_height.is_some_and(|nh| nh + 1 < height) {
            self.learn_named(peer, now_ns);
            self.penalize(peer, now_ns);
            return;
        }
        match &mut self.plan {
            Some(p) if p.slot.height == height => {
                if p.misses.len() < 1024 {
                    p.misses.push((peer, land));
                }
            }
            _ => {
                if let Some((_, b, f)) = self.last_build.filter(|l| l.0 == height) {
                    let late = self.late_miss(land, b, f);
                    self.learn(peer, land as i64 - b as i64, false, late, now_ns);
                    if late {
                        self.strike(peer, now_ns);
                    }
                }
            }
        }
    }

    /// The tx is in a block (seen, not only accepted): no more sends for it.
    pub fn tx_landed(&mut self, tx_id: u64) {
        let n = self.txs.len();
        self.txs.retain(|t| t.id != tx_id);
        if self.txs.len() < n {
            self.stats.landed += 1;
        }
    }

    /// End of the back-off of `peer` (None: not backed off at the last call's time).
    pub fn backoff_until(&self, peer: &NodeId) -> Option<u64> {
        self.peers.get(peer).map(|p| p.back_until).filter(|&t| t > self.now)
    }

    /// Push tx_id so that it arrives `lead_ns` before the earliest build of
    /// the next block at the proposer(s) that can build it.
    pub fn submit_tx(&mut self, tx_id: u64, lead_ns: u64, now_ns: u64) {
        self.now = self.now.max(now_ns);
        let mut tx = Tx { id: tx_id, lead: lead_ns, sends: vec![], done: vec![], noroute: None, late: false, rerouted: false };
        self.route(&mut tx, now_ns);
        if tx.sends.is_empty() && tx.noroute.is_none() {
            // No plan: nothing known about the next proposer.
            tx.noroute = Some(([0; 20], now_ns));
        }
        self.txs.push(tx);
    }

    /// The current near set (fallback peers, best first): (peer, score ns,
    /// availability estimate ns or None = no history). Score = availability
    /// (decayed) + one-way delay.
    pub fn near_set(&self) -> Vec<(NodeId, u64, Option<u64>)> {
        self.near_peers(&[]).into_iter().map(|id| (id, self.score(&id), self.peers.get(&id).and_then(|p| p.avail).map(|_| self.avail(&id)))).collect()
    }

    pub fn estimate(&self) -> Option<Estimate> {
        let p = self.plan.as_ref()?;
        let earliest = *p.s.iter().find(|&&s| s != u64::MAX)?;
        Some(Estimate { height: p.slot.height, earliest_ns: earliest, p10_ns: earliest + p.q10, p50_ns: earliest + p.q50, p90_ns: earliest + p.q90, slot1_ns: p.w.get(1).copied().unwrap_or(u64::MAX) })
    }

    /// Due actions (send now) and the next time something becomes due.
    pub fn next(&mut self, now_ns: u64) -> (Vec<Action>, u64) {
        self.now = self.now.max(now_ns);
        let mut out = vec![];
        // Pusher.
        for tx in &mut self.txs {
            if let Some((p, t)) = tx.noroute {
                if t <= now_ns {
                    out.push(Action::TxNoRoute { tx_id: tx.id, proposer: p });
                    tx.noroute = None;
                }
            }
            let mut i = 0;
            while i < tx.sends.len() {
                let (peer, t) = tx.sends[i];
                if t <= now_ns {
                    tx.sends.swap_remove(i);
                    if self.peers.get(&peer).is_some_and(|p| p.up) && !tx.done.contains(&peer) {
                        tx.done.push(peer);
                        out.push(Action::PushTx { peer, tx_id: tx.id });
                        self.stats.pushes += 1;
                    }
                } else {
                    i += 1;
                }
            }
        }
        self.txs.retain(|t| !t.sends.is_empty() || t.noroute.is_some());
        // Puller.
        if let Some(mut plan) = self.plan.take() {
            let held = plan.found_at.is_some_and(|f| now_ns < f + self.cfg.found_hold_ns);
            if !held {
                // One ranking per call (admit only touches send queues).
                let r = self.ranked(&[]);
                for i in 0..plan.streams.len() {
                    // At most one query per stream per call; later landings
                    // whose send time already passed are skipped.
                    if let Some(peer) = self.stream_peer_r(&plan, i, &r) {
                        let st = &plan.streams[i];
                        if st.land != u64::MAX && st.land.saturating_sub(self.ow(&peer)) <= now_ns {
                            if self.admit(&peer, now_ns) {
                                out.push(Action::Query { peer, height: plan.slot.height });
                            }
                            plan.streams[i].rr += 1;
                            loop {
                                self.advance(&mut plan, i);
                                let st = &plan.streams[i];
                                let ow = self.stream_peer_r(&plan, i, &r).map_or(0, |p| self.ow(&p));
                                if st.land == u64::MAX || st.land.saturating_sub(ow) > now_ns {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            self.plan = Some(plan);
        }
        let wake = self.wake(now_ns);
        (out, wake)
    }

    // ---- internals ----

    fn quantile(&self, q: f64) -> u64 {
        if self.waits.is_empty() {
            return 0;
        }
        let mut v: Vec<u64> = self.waits.iter().copied().collect();
        v.sort_unstable();
        v[((v.len() - 1) as f64 * q) as usize]
    }

    /// Up and not backed off (at the last call's time).
    fn up(&self, p: &NodeId) -> bool {
        self.peers.get(p).is_some_and(|x| x.up && x.back_until <= self.now)
    }

    fn clear(&mut self, peer: &NodeId) {
        if let Some(p) = self.peers.get_mut(peer) {
            p.back_n = 0;
            p.back_until = 0;
            p.strikes = 0;
        }
    }

    /// A miss that landed after the block existed for a while, or after
    /// another peer's query found it.
    fn late_miss(&self, land: u64, build: u64, first_hit_land: Option<u64>) -> bool {
        land > build + self.cfg.behind_grace_ns || first_hit_land.is_some_and(|f| land > f + self.cfg.behind_hit_grace_ns)
    }

    fn strike(&mut self, peer: NodeId, now: u64) {
        let p = self.peers.entry(peer).or_default();
        p.strikes += 1;
        if p.strikes >= self.cfg.behind_misses {
            self.penalize(peer, now);
        }
    }

    fn penalize(&mut self, peer: NodeId, now: u64) {
        let (base, cap) = (self.cfg.behind_base_ns, self.cfg.behind_cap_ns);
        let p = self.peers.entry(peer).or_default();
        p.back_n = (p.back_n + 1).min(40);
        p.back_until = now + base.saturating_mul(1 << (p.back_n - 1)).min(cap);
        p.strikes = 0;
        self.stats.backoffs += 1;
        // The near fallback takes over at the fast rate if this was the
        // slot's proposer.
        if let Some(mut plan) = self.plan.take() {
            let first = self.near_land(&plan, None).max(now);
            let near = plan.streams.last_mut().unwrap();
            near.land = near.land.min(first);
            self.plan = Some(plan);
        }
    }

    /// One-way estimate: half the smoothed round trip.
    fn ow(&self, p: &NodeId) -> u64 {
        self.peers.get(p).and_then(|x| x.srtt).unwrap_or(self.cfg.default_rtt_ns) / 2
    }

    fn jitter(&self, p: &NodeId) -> u64 {
        self.peers.get(p).filter(|x| x.srtt.is_some()).map_or(self.cfg.default_rtt_ns / 2, |x| 2 * x.rttvar)
    }

    /// Up, not backed-off peers sorted by score (availability + one-way;
    /// no round trip sample last), excluding `not`.
    fn near_peers(&self, not: &[NodeId]) -> Vec<NodeId> {
        let mut v = self.ranked(not);
        v.truncate(self.cfg.near);
        v
    }

    fn ranked(&self, not: &[NodeId]) -> Vec<NodeId> {
        // Score from the entry itself: no map lookups per peer.
        let mut v: Vec<(u64, NodeId)> = self.peers.iter().filter(|(id, p)| p.up && p.back_until <= self.now && !not.contains(id)).map(|(id, p)| (if p.srtt.is_some() { self.avail_of(p).saturating_add(p.srtt.unwrap_or(self.cfg.default_rtt_ns) / 2) } else { u64::MAX }, *id)).collect();
        v.sort_unstable();
        v.into_iter().map(|x| x.1).collect()
    }

    /// Decayed availability estimate (neutral with no history).
    fn avail(&self, id: &NodeId) -> u64 {
        self.peers.get(id).map_or(self.cfg.avail_neutral_ns, |p| self.avail_of(p))
    }

    fn avail_of(&self, p: &Peer) -> u64 {
        let n = self.cfg.avail_neutral_ns;
        match p.avail {
            None => n,
            Some((a, t)) => {
                let k = 0.5f64.powf(self.now.saturating_sub(t) as f64 / self.cfg.avail_half_life_ns.max(1) as f64);
                (n as f64 + (a as f64 - n as f64) * k).max(0.0) as u64
            }
        }
    }

    fn score(&self, id: &NodeId) -> u64 {
        self.avail(id).saturating_add(self.ow(id))
    }

    /// One answer with its landing offset from the build (ns, negative =
    /// before the build). A miss before the build says nothing.
    fn learn(&mut self, peer: NodeId, off: i64, hit: bool, late: bool, now: u64) {
        let a0 = self.avail(&peer);
        let a = if hit {
            a0.min(off.max(0) as u64)
        } else if off < 0 {
            return;
        } else {
            let mut a = a0.max(off as u64 + self.cfg.avail_miss_step_ns);
            if late {
                a = a.max(2 * a0);
            }
            a
        };
        let cap = self.cfg.avail_cap_ns;
        self.peers.entry(peer).or_default().avail = Some((a.min(cap), now.max(self.now)));
    }

    fn learn_named(&mut self, peer: NodeId, now: u64) {
        let a = (2 * self.avail(&peer)).max(self.cfg.avail_named_ns).min(self.cfg.avail_cap_ns);
        self.peers.entry(peer).or_default().avail = Some((a, now.max(self.now)));
    }

    /// Slot whose window holds time t (None before the parent's slot 0 or
    /// after the last known slot).
    fn slot_at(plan: &Plan, t: u64) -> Option<usize> {
        (0..plan.slot.proposers.len()).find(|&k| t >= plan.w[k] && t < plan.w[k + 1])
    }

    /// The stream's peer, given the full ranking `r` (ranked(&[])): ranked(not)
    /// is r without `not`, since the sort key (score, id) is unique.
    fn stream_peer_r(&self, plan: &Plan, i: usize, r: &[NodeId]) -> Option<NodeId> {
        let st = &plan.streams[i];
        match st.kind {
            // A back-off does not stop the slot's own proposer: one that names
            // an old block lacks the parent, gets it, then builds at once.
            Kind::Proposer(k) => Some(plan.slot.proposers[k]).filter(|p| self.peers.get(p).is_some_and(|x| x.up)),
            Kind::Near => {
                let k = Self::slot_at(plan, st.land);
                let not: Vec<NodeId> = k.map(|k| plan.slot.proposers[k]).into_iter().collect();
                let e = self.cfg.explore_every;
                let v: Vec<NodeId> = r.iter().filter(|p| !not.contains(p)).copied().collect();
                if e > 0 && st.rr % e == e - 1 {
                    if let Some(x) = v.iter().skip(self.cfg.near).min_by_key(|id| (self.peers[*id].last_q, **id)).copied() {
                        return Some(x);
                    }
                }
                let v = &v[..v.len().min(self.cfg.near)];
                (!v.is_empty()).then(|| v[st.rr % v.len()])
            }
        }
    }

    /// Next near landing strictly after `prev` (None: the first one).
    fn near_land(&self, plan: &Plan, prev: Option<u64>) -> u64 {
        let first = *plan.s.iter().find(|&&s| s != u64::MAX).unwrap_or(&plan.w[plan.w.len() - 1]);
        let end = plan.w[plan.w.len() - 1];
        let gap = |t: u64| match Self::slot_at(plan, t) {
            Some(k) if self.up(&plan.slot.proposers[k]) => self.cfg.fallback_ns,
            Some(_) => self.cfg.fallback_down_ns,
            None => self.cfg.stall_ns,
        };
        let start = |t: u64| match Self::slot_at(plan, t) {
            Some(k) if plan.s[k] != u64::MAX => plan.s[k] + if self.up(&plan.slot.proposers[k]) { self.cfg.fallback_start_ns } else { self.cfg.fallback_down_start_ns },
            _ => t,
        };
        match prev {
            None => start(first.max(plan.w[0])),
            Some(t) => {
                let mut n = t + gap(t);
                // Entering a new slot: begin at its own fallback start.
                if let (Some(a), Some(b)) = (Self::slot_at(plan, t), Self::slot_at(plan, n)) {
                    if a != b {
                        n = n.max(start(n));
                    }
                }
                if n >= end && t < end {
                    n = n.max(end);
                }
                n
            }
        }
    }

    fn advance(&self, plan: &mut Plan, i: usize) {
        let land = plan.streams[i].land;
        let next = match plan.streams[i].kind {
            Kind::Proposer(k) => {
                plan.streams[i].j += 1;
                let j = plan.streams[i].j;
                let b = &self.cfg.burst_ns;
                let base = plan.s[k] + plan.q10;
                let n = if j < b.len() { base + b[j] } else { land.max(base + b.last().copied().unwrap_or(0)) + self.cfg.tail_ns };
                // The slot proposer cannot build after its slot ends; one more
                // landing at most past the border covers a block built just before it.
                if n > plan.w[k + 1] + self.cfg.tail_ns {
                    u64::MAX
                } else {
                    n
                }
            }
            Kind::Near => self.near_land(plan, Some(land)),
        };
        plan.streams[i].land = next;
    }

    /// Budget check; records the send when admitted.
    fn admit(&mut self, peer: &NodeId, now: u64) -> bool {
        let lo = now.saturating_sub(SEC - 1);
        while self.total.front().is_some_and(|&t| t < lo) {
            self.total.pop_front();
        }
        let cap_total = self.cfg.total_qps;
        let cap_peer = self.cfg.peer_qps;
        let p = self.peers.entry(*peer).or_default();
        while p.sent.front().is_some_and(|&t| t < lo) {
            p.sent.pop_front();
        }
        if p.sent.len() >= cap_peer || self.total.len() >= cap_total {
            self.stats.dropped += 1;
            return false;
        }
        p.sent.push_back(now);
        p.last_q = now;
        self.total.push_back(now);
        self.stats.queries += 1;
        true
    }

    fn wake(&self, now: u64) -> u64 {
        let mut w = u64::MAX;
        for tx in &self.txs {
            for &(_, t) in &tx.sends {
                w = w.min(t);
            }
            if let Some((_, t)) = tx.noroute {
                w = w.min(t);
            }
        }
        if let Some(plan) = &self.plan {
            // A back-off that ends brings a peer back into the plan.
            for p in self.peers.values() {
                if p.up && p.back_until > now {
                    w = w.min(p.back_until);
                }
            }
            let hold = plan.found_at.map(|f| f + self.cfg.found_hold_ns).filter(|&h| h > now);
            let r = self.ranked(&[]);
            for i in 0..plan.streams.len() {
                let st = &plan.streams[i];
                if st.land == u64::MAX {
                    continue;
                }
                // A stream with no usable peer wakes nobody: an on_up or
                // on_rtt call comes first, and the caller calls next after it.
                if let Some(peer) = self.stream_peer_r(plan, i, &r) {
                    let t = st.land.saturating_sub(self.ow(&peer));
                    w = w.min(hold.map_or(t, |h| t.max(h)));
                }
            }
        }
        w.max(now + 1)
    }

    /// Plan the sends of one tx against the current plan.
    fn route(&self, tx: &mut Tx, now: u64) {
        let Some(plan) = &self.plan else { return };
        let n = plan.slot.proposers.len();
        // First slot that can still build: its window has not ended.
        let Some(k) = (0..n).find(|&k| plan.s[k] != u64::MAX && now < plan.w[k + 1]) else { return };
        let add = |peer: NodeId, at: u64, tx: &mut Tx| {
            if !tx.done.contains(&peer) && !tx.sends.iter().any(|s| s.0 == peer) {
                tx.sends.push((peer, at.max(now)));
            }
        };
        let send_for = |peer: &NodeId, build: u64, lead: u64| build.saturating_sub(lead + self.ow(peer) + self.jitter(peer));
        let pk = plan.slot.proposers[k];
        let est = plan.s[k];
        // A backed-off proposer is still the expected builder: the pusher
        // ignores the back-off (only the puller drops it).
        let up = |p: &NodeId| self.peers.get(p).is_some_and(|x| x.up);
        if up(&pk) {
            let at = send_for(&pk, est, tx.lead);
            // Rule R (old Go buddy txout.go:23): a tx that cannot make the
            // lead for this height also goes to the next height's builder,
            // routed when that height is planned (on_block).
            tx.late |= at < now;
            add(pk, at, tx);
        } else {
            tx.noroute = Some((pk, now));
            tx.late = true;
            if let Some(&near) = self.near_peers(&[pk]).first() {
                add(near, now, tx);
            }
        }
        // Slot border: timed for the next slot's earliest build. It fires
        // only if no block came first (on_block drops it).
        if k + 1 < n && plan.s[k + 1] != u64::MAX {
            let p1 = plan.slot.proposers[k + 1];
            if up(&p1) {
                add(p1, send_for(&p1, plan.s[k + 1], tx.lead), tx);
            }
        }
    }
}

/// ACP-226 minimum block delay in ms from a header's MinDelayExcess:
/// CalculatePrice(1, excess, 2^20) (`vms/saevm/cchain/dynamic/delay.go:32-43`,
/// `vms/components/gas` CalculatePrice: the EIP-4844 fake exponential).
pub fn min_delay_ms(excess: u64) -> u64 {
    const DEN: u128 = 1 << 20;
    let (num, mut acc, mut out, mut i) = (excess as u128, DEN, 0u128, 1u128);
    let max = DEN * u64::MAX as u128;
    while acc > 0 {
        out += acc;
        if out >= max {
            return u64::MAX;
        }
        acc = acc * num / (DEN * i);
        i += 1;
    }
    (out / DEN) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn acp226_values() {
        // InitialDelayExponent decodes to 2,000 ms (dynamic/delay.go:20-27).
        assert_eq!(min_delay_ms(7_970_124), 2000);
        assert_eq!(min_delay_ms(7_970_123), 1999);
        // Fuji value in all 60,000 recorded headers.
        assert_eq!(min_delay_ms(7_132_828), 900);
        assert_eq!(min_delay_ms(0), 1);
    }
}
