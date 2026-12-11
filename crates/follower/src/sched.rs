//! WHEN and TO WHOM: the one seam for the block puller and the tx pusher.
//! The follower only wires: it reports peers up and down, round trips, each
//! new tip as a [`Slot`], answers and txs; the [`Pacer`] thread runs the
//! [`Action`]s that `next` returns at their time and writes them itself.
//! The real scheduler is the pure library `scheduler`; [`Aimed`] is the old simple
//! poll, kept for A/B. Times are CLOCK_REALTIME ns.

use crate::wire::Wire;
use avanet::{Id, NodeId};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub use scheduler::{min_delay_ms, Action, Slot};

const MS: u64 = 1_000_000;
const DEADLINE: Duration = Duration::from_secs(2);

pub trait Scheduler: Send {
    fn on_up(&mut self, peer: NodeId);
    fn on_down(&mut self, peer: NodeId);
    fn on_rtt(&mut self, peer: NodeId, rtt_ns: u64, now: u64);
    fn on_block(&mut self, slot: Slot, now: u64);
    /// `named_height`: height of the block the Chits named, if we hold it
    fn on_answer(&mut self, peer: NodeId, height: u64, had_block: bool, named_height: Option<u64>, now: u64);
    fn submit_tx(&mut self, tx_id: u64, lead_ns: u64, now: u64);
    /// the tx is in a block we saw: no more sends
    fn tx_landed(&mut self, tx_id: u64);
    /// actions due now, and when to call again (ns)
    fn next(&mut self, now: u64) -> (Vec<Action>, u64);
    fn name(&self) -> &'static str;
    /// One log line about the peer choice (NEAR), empty if none.
    fn report(&self) -> String {
        String::new()
    }
    /// The nearest peers, best first (for Gets of a missing block).
    fn near(&self) -> Vec<NodeId> {
        vec![]
    }
}

impl Scheduler for scheduler::Scheduler {
    fn on_up(&mut self, peer: NodeId) {
        scheduler::Scheduler::on_up(self, peer.0)
    }
    fn on_down(&mut self, peer: NodeId) {
        scheduler::Scheduler::on_down(self, peer.0)
    }
    fn on_rtt(&mut self, peer: NodeId, rtt_ns: u64, now: u64) {
        scheduler::Scheduler::on_rtt(self, peer.0, rtt_ns, now)
    }
    fn on_block(&mut self, slot: Slot, now: u64) {
        scheduler::Scheduler::on_block(self, slot, now)
    }
    fn on_answer(&mut self, peer: NodeId, height: u64, had_block: bool, named_height: Option<u64>, now: u64) {
        scheduler::Scheduler::on_answer(self, peer.0, height, had_block, named_height, now)
    }
    fn submit_tx(&mut self, tx_id: u64, lead_ns: u64, now: u64) {
        scheduler::Scheduler::submit_tx(self, tx_id, lead_ns, now)
    }
    fn tx_landed(&mut self, tx_id: u64) {
        scheduler::Scheduler::tx_landed(self, tx_id)
    }
    fn next(&mut self, now: u64) -> (Vec<Action>, u64) {
        scheduler::Scheduler::next(self, now)
    }
    fn name(&self) -> &'static str {
        "sched"
    }
    fn report(&self) -> String {
        let v: Vec<String> = self.near_set().into_iter().map(|(id, score, avail)| format!("{}:score_ms={:.1}:avail_ms={}", NodeId(id), score as f64 / 1e6, avail.map_or("none".into(), |a| format!("{:.1}", a as f64 / 1e6)))).collect();
        format!("NEAR {} backoffs {}", v.join(" "), self.stats().backoffs)
    }
    fn near(&self) -> Vec<NodeId> {
        self.near_set().into_iter().map(|(id, _, _)| NodeId(id)).collect()
    }
}

/// The old aimed poll (A/B baseline, unchanged rule): the slot-0 proposer
/// every `every` from the parent's C header time (the ACP-226 delay is not
/// used, as before), slot-1 and slot-2 proposers every 4 x `every`; nothing
/// else. At 50 ms: 20 queries/s to the slot-0 proposer, 5/s to each backup,
/// only while a height is open. Txs: no plan, so each one comes back at
/// once as `TxNoRoute` with a zero proposer (the caller sends by rule R).
pub struct Aimed {
    pub every: u64,
    slot: Option<Slot>,
    next0: u64,
    next_b: u64,
    txs: Vec<u64>,
}

impl Aimed {
    pub fn new(every_ms: u64) -> Aimed {
        Aimed { every: every_ms * MS, slot: None, next0: 0, next_b: 0, txs: vec![] }
    }
}

impl Default for Aimed {
    fn default() -> Self {
        Aimed::new(50)
    }
}

impl Scheduler for Aimed {
    fn on_up(&mut self, _: NodeId) {}
    fn on_down(&mut self, _: NodeId) {}
    fn on_rtt(&mut self, _: NodeId, _: u64, _: u64) {}
    fn on_block(&mut self, slot: Slot, now: u64) {
        let start = (slot.parent_time_ms * MS).max(now);
        self.next0 = start;
        self.next_b = start;
        self.slot = Some(slot);
    }
    fn on_answer(&mut self, _: NodeId, _: u64, _: bool, _: Option<u64>, _: u64) {}
    fn submit_tx(&mut self, tx_id: u64, _: u64, _: u64) {
        self.txs.push(tx_id);
    }
    fn tx_landed(&mut self, tx_id: u64) {
        self.txs.retain(|t| *t != tx_id);
    }
    fn next(&mut self, now: u64) -> (Vec<Action>, u64) {
        let mut v: Vec<Action> = self.txs.drain(..).map(|tx_id| Action::TxNoRoute { tx_id, proposer: [0; 20] }).collect();
        let Some(s) = &self.slot else { return (v, now + 20 * MS) };
        if now >= self.next0 {
            if let Some(p) = s.proposers.first() {
                v.push(Action::Query { peer: *p, height: s.height });
            }
            self.next0 = now + self.every;
        }
        if now >= self.next_b {
            for p in s.proposers.iter().skip(1).take(2) {
                if Some(p) != s.proposers.first() && !v.iter().any(|a| matches!(a, Action::Query { peer, .. } if peer == p)) {
                    v.push(Action::Query { peer: *p, height: s.height });
                }
            }
            self.next_b = now + 4 * self.every;
        }
        (v, self.next0.min(self.next_b))
    }
    fn name(&self) -> &'static str {
        "aimed"
    }
}

/// One puller query on the wire (for the answer's log line).
#[derive(Clone, Copy, Debug)]
pub struct SentQ {
    pub height: u64,
    pub peer: NodeId,
    /// when the scheduler wanted it written (0: due at once, no timer)
    pub planned: u64,
    pub sent: u64,
}

/// A tx handed to the pusher.
pub struct PTx {
    pub hash: [u8; 32],
    pub app: Vec<u8>,
    pub lead_ns: u64,
    pub submit_ns: u64,
}

pub struct PacerSt {
    pub sched: Box<dyn Scheduler>,
    dirty: bool,
    /// no actions while the follower bootstraps
    pub paused: bool,
    /// the block the puller's PullQuery names
    pub name: Id,
    pub txs: HashMap<u64, PTx>,
    next_tx: u64,
    /// rule R targets for a tx with no plan
    pub rule_r: Vec<NodeId>,
    /// queries per peer since the last take (NSTAT)
    pub per_peer: HashMap<NodeId, u64>,
    pub queries: u64,
    pub pushes: u64,
    /// write time - planned time of timer-due actions (ns), since the last take
    pub late: Vec<u64>,
    pub log: Vec<String>,
}

/// The puller and pusher thread: calls `next` at the scheduler's wake time
/// and writes the actions itself (avanet writes on the caller's thread).
pub struct Pacer {
    pub st: Mutex<PacerSt>,
    cv: Condvar,
    pub sent: Mutex<HashMap<u32, SentQ>>,
    req: AtomicU32,
    chain: Id,
    lo: u32,
    hi: u32,
}

impl Pacer {
    pub fn new(sched: Box<dyn Scheduler>, chain: Id, lo: u32, hi: u32) -> Arc<Pacer> {
        Arc::new(Pacer {
            st: Mutex::new(PacerSt {
                sched,
                dirty: false,
                paused: true,
                name: Id([0; 32]),
                txs: HashMap::new(),
                next_tx: 1,
                rule_r: vec![],
                per_peer: HashMap::new(),
                queries: 0,
                pushes: 0,
                late: vec![],
                log: vec![],
            }),
            cv: Condvar::new(),
            sent: Mutex::new(HashMap::new()),
            req: AtomicU32::new(lo),
            chain,
            lo,
            hi,
        })
    }

    /// The next request ID in the puller's range (shared with the follower's
    /// discovery Gets).
    pub fn next_req(&self) -> u32 {
        let (lo, hi) = (self.lo, self.hi);
        let step = |r: u32| if r >= hi || r < lo { lo } else { r + 1 };
        step(self.req.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |r| Some(step(r))).unwrap())
    }

    /// Runs `f` on the state and wakes the thread to plan again.
    pub fn with<T>(&self, f: impl FnOnce(&mut PacerSt) -> T) -> T {
        let mut g = self.st.lock().unwrap();
        let r = f(&mut g);
        g.dirty = true;
        drop(g);
        self.cv.notify_one();
        r
    }

    /// A tx to push `lead_ns` before the next build; returns its tx ID.
    pub fn submit_tx(&self, hash: [u8; 32], app: Vec<u8>, lead_ns: u64) -> u64 {
        let now = avanet::now_ns();
        self.with(|s| {
            let id = s.next_tx;
            s.next_tx += 1;
            s.txs.insert(id, PTx { hash, app, lead_ns, submit_ns: now });
            s.sched.submit_tx(id, lead_ns, now);
            id
        })
    }

    /// A block holds these tx hashes (seen, not only accepted): each of our
    /// txs among them gets no more sends. Returns (tx ID, hash) of those found.
    pub fn txs_seen(&self, hashes: &[[u8; 32]]) -> Vec<(u64, [u8; 32])> {
        let mut g = self.st.lock().unwrap();
        if g.txs.is_empty() {
            return vec![];
        }
        let found: Vec<(u64, [u8; 32])> = g.txs.iter().filter(|(_, t)| hashes.contains(&t.hash)).map(|(id, t)| (*id, t.hash)).collect();
        for (id, _) in &found {
            g.txs.remove(id);
            g.sched.tx_landed(*id);
        }
        found
    }

    pub fn start(self: &Arc<Self>, net: Arc<dyn Wire>) {
        let me = self.clone();
        std::thread::Builder::new().name("pacer".into()).spawn(move || me.run(net)).expect("pacer thread");
    }

    fn run(&self, net: Arc<dyn Wire>) {
        // wake on time: no 50 us default timer slack on this thread
        unsafe {
            libc::prctl(libc::PR_SET_TIMERSLACK, 1 as libc::c_ulong, 0, 0, 0);
        }
        let mut planned = 0u64;
        let mut g = self.st.lock().unwrap();
        loop {
            if g.paused {
                g.dirty = false;
                g = self.cv.wait_timeout(g, Duration::from_millis(50)).unwrap().0;
                planned = 0;
                continue;
            }
            let now = avanet::now_ns();
            let timer = planned != 0 && now >= planned;
            let (acts, wake) = g.sched.next(now);
            g.dirty = false;
            let name = g.name;
            // tx bytes for the pushes (removed after the last planned send is
            // not known here: kept until the tx map is trimmed below)
            let pushes: Vec<(NodeId, u64, Option<([u8; 32], Vec<u8>, u64)>)> = acts
                .iter()
                .filter_map(|a| match a {
                    Action::PushTx { peer, tx_id } => Some((NodeId(*peer), *tx_id, g.txs.get(tx_id).map(|t| (t.hash, t.app.clone(), t.lead_ns)))),
                    Action::TxNoRoute { tx_id, proposer } => {
                        let targets = if *proposer == [0; 20] { g.rule_r.clone() } else { vec![] };
                        Some((NodeId(*proposer), *tx_id | (1 << 63), g.txs.get(tx_id).map(|t| (t.hash, t.app.clone(), t.lead_ns)).filter(|_| !targets.is_empty())))
                    }
                    _ => None,
                })
                .collect();
            let rule_r = g.rule_r.clone();
            drop(g);
            let mut out_log = vec![];
            let mut late = vec![];
            let mut per_peer: Vec<NodeId> = vec![];
            let mut npush = 0;
            for a in &acts {
                if let Action::Query { peer, height } = a {
                    let peer = NodeId(*peer);
                    let r = self.next_req();
                    let t = net.pull_query(peer, self.chain, r, DEADLINE, name, *height);
                    if t != 0 {
                        if timer {
                            late.push(t.saturating_sub(planned));
                        }
                        self.sent.lock().unwrap().insert(r, SentQ { height: *height, peer, planned: if timer { planned } else { 0 }, sent: t });
                        per_peer.push(peer);
                    }
                }
            }
            for (peer, tx_id, tx) in pushes {
                let Some((hash, app, lead)) = tx else {
                    if tx_id >> 63 == 1 {
                        out_log.push(format!("TXNOROUTE tx {} proposer {peer} (a near peer send is planned by the scheduler)", tx_id & !(1 << 63)));
                    }
                    continue;
                };
                let hx: String = hash.iter().map(|b| format!("{b:02x}")).collect();
                if tx_id >> 63 == 1 {
                    // no plan: rule R (slot-0 proposers of tip+1..tip+3) now
                    let w = net.app_gossip(&rule_r, self.chain, &app);
                    for (p, t) in w {
                        out_log.push(format!("TXPUSH 0x{hx} peer {p} lead_ms {} planned 0 write_ns {t} rule_r", lead / MS));
                        npush += 1;
                    }
                } else {
                    let w = net.app_gossip(&[peer], self.chain, &app);
                    for (p, t) in w {
                        if timer && t != 0 {
                            late.push(t.saturating_sub(planned));
                        }
                        out_log.push(format!("TXPUSH 0x{hx} peer {p} lead_ms {} planned {} write_ns {t}", lead / MS, if timer { planned } else { 0 }));
                        npush += 1;
                    }
                }
            }
            g = self.st.lock().unwrap();
            g.queries += per_peer.len() as u64;
            g.pushes += npush;
            for p in per_peer {
                *g.per_peer.entry(p).or_default() += 1;
            }
            g.late.extend(late);
            g.log.extend(out_log);
            // a tx is dropped 30 s after its submit (its sends are long due)
            let now = avanet::now_ns();
            g.txs.retain(|_, t| now < t.submit_ns + 30_000_000_000);
            if g.dirty {
                planned = 0;
                continue;
            }
            let d = wake.saturating_sub(avanet::now_ns());
            if d > 0 {
                let cap = 50 * MS;
                g = self.cv.wait_timeout(g, Duration::from_nanos(d.min(cap))).unwrap().0;
                planned = if d <= cap { wake } else { 0 };
            } else {
                planned = wake;
            }
        }
    }
}

/// p50, p99 and max of a sample, in µs.
pub fn quantiles_us(v: &mut [u64]) -> (u64, u64, u64) {
    if v.is_empty() {
        return (0, 0, 0);
    }
    v.sort_unstable();
    let q = |f: f64| v[((v.len() - 1) as f64 * f) as usize] / 1000;
    (q(0.5), q(0.99), v[v.len() - 1] / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aimed_rates() {
        let ids: Vec<[u8; 20]> = (1..=3u8).map(|i| [i; 20]).collect();
        let mut a = Aimed::default();
        let t0 = 1_000 * MS;
        assert_eq!(a.next(t0).0, vec![]);
        // the old rule: from the parent time, the min delay is not used
        a.on_block(Slot { height: 9, parent_pvm_time_s: 1, parent_time_ms: 1_100, min_delay_ms: 900, proposers: ids.clone() }, t0);
        let (v, w) = a.next(t0);
        assert!(v.is_empty() && w == t0 + 100 * MS);
        let mut n = [0; 3];
        let mut t = t0;
        while t < t0 + 1100 * MS {
            let (v, w) = a.next(t);
            for x in v {
                let Action::Query { peer, height } = x else { panic!() };
                assert_eq!(height, 9);
                n[ids.iter().position(|p| *p == peer).unwrap()] += 1;
            }
            t = w.max(t + 1);
        }
        assert_eq!(n, [20, 5, 5]);
    }
}

#[cfg(test)]
mod pacer_tests {
    use super::*;
    use avanet::{ChainId, Stats};

    struct Rec(Mutex<Vec<(char, NodeId, u64, Id)>>);
    impl Wire for Rec {
        fn node_id(&self) -> NodeId {
            NodeId([0; 20])
        }
        fn pull_query(&self, peer: NodeId, _: ChainId, _: u32, _: Duration, block: Id, _: u64) -> u64 {
            let t = avanet::now_ns();
            self.0.lock().unwrap().push(('q', peer, t, block));
            t
        }
        fn get(&self, _: NodeId, _: ChainId, _: u32, _: Duration, _: Id) -> u64 {
            0
        }
        fn get_ancestors(&self, _: NodeId, _: ChainId, _: u32, _: Duration, _: Id) -> u64 {
            0
        }
        fn put(&self, _: NodeId, _: ChainId, _: u32, _: &[u8]) -> u64 {
            0
        }
        fn get_accepted_frontier(&self, _: NodeId, _: ChainId, _: u32, _: Duration) -> u64 {
            0
        }
        fn get_accepted(&self, _: NodeId, _: ChainId, _: u32, _: Duration, _: &[Id]) -> u64 {
            0
        }
        fn app_gossip(&self, peers: &[NodeId], _: ChainId, _: &[u8]) -> Vec<(NodeId, u64)> {
            let t = avanet::now_ns();
            peers.iter().map(|p| {
                self.0.lock().unwrap().push(('t', *p, t, Id([0; 32])));
                (*p, t)
            }).collect()
        }
        fn want_peers(&self, _: &[NodeId]) {}
        fn is_up(&self, _: &NodeId) -> bool {
            true
        }
        fn stats(&self) -> Stats {
            Stats::default()
        }
    }

    /// The library scheduler on the pacer thread: the first burst query to
    /// the slot-0 proposer and a tx push go out at their planned time.
    #[test]
    fn pacer_writes_on_time() {
        let rec = Arc::new(Rec(Mutex::new(vec![])));
        let p = Pacer::new(Box::new(scheduler::Scheduler::new(scheduler::Config::default())), Id([1; 32]), 10, 1000);
        p.start(rec.clone());
        let ids: Vec<NodeId> = (1..=4u8).map(|i| NodeId([i; 20])).collect();
        let now = avanet::now_ns();
        let name = Id([7; 32]);
        // parent built 700 ms ago, 900 ms delay: the earliest build is in 200 ms
        let parent_ms = now / MS - 700;
        let e = (parent_ms + 900) * MS;
        p.with(|s| {
            for i in &ids {
                s.sched.on_up(*i);
                s.sched.on_rtt(*i, 20 * MS, now);
            }
            s.sched.on_block(Slot { height: 5, parent_pvm_time_s: parent_ms / 1000, parent_time_ms: parent_ms, min_delay_ms: 900, proposers: ids.iter().map(|n| n.0).collect() }, now);
            s.name = name;
            s.paused = false;
        });
        let (h, tx) = ([3; 32], vec![1, 2, 3]);
        let _ = p.submit_tx(h, tx, 20 * MS);
        std::thread::sleep(Duration::from_millis(500));
        let w = rec.0.lock().unwrap().clone();
        let q0: Vec<u64> = w.iter().filter(|x| x.0 == 'q' && x.1 == ids[0]).map(|x| x.2).collect();
        assert!(w.iter().all(|x| x.0 != 'q' || x.3 == name), "queries name the given block");
        // first landing e + 1 ms, one-way 10 ms: written at e - 9 ms
        let first = q0[0] as i64 - (e as i64 - 9 * MS as i64);
        assert!((0..3_000_000).contains(&first), "first query {first} ns after its planned time");
        // the push: e - lead 20 - one-way 10 - 2 x rttvar (10) = e - 50 ms
        let t: Vec<u64> = w.iter().filter(|x| x.0 == 't' && x.1 == ids[0]).map(|x| x.2).collect();
        assert_eq!(t.len(), 1, "one push to the slot-0 proposer");
        let d = t[0] as i64 - (e as i64 - 50 * MS as i64);
        assert!((0..3_000_000).contains(&d), "push {d} ns after its planned time");
        let mut late = std::mem::take(&mut p.st.lock().unwrap().late);
        let (p50, p99, max) = quantiles_us(&mut late);
        eprintln!("pacer: {} queries, lateness p50 {p50} p99 {p99} max {max} us", q0.len());
        assert!(max < 3000);
    }

    /// A tx seen in a block before its planned send is never pushed.
    #[test]
    fn seen_tx_is_not_pushed() {
        let rec = Arc::new(Rec(Mutex::new(vec![])));
        let p = Pacer::new(Box::new(scheduler::Scheduler::new(scheduler::Config::default())), Id([1; 32]), 10, 1000);
        p.start(rec.clone());
        let ids: Vec<NodeId> = (1..=4u8).map(|i| NodeId([i; 20])).collect();
        let now = avanet::now_ns();
        // earliest build in 300 ms: the push is planned about 250 ms from now
        let parent_ms = now / MS - 600;
        p.with(|s| {
            for i in &ids {
                s.sched.on_up(*i);
                s.sched.on_rtt(*i, 20 * MS, now);
            }
            s.sched.on_block(Slot { height: 5, parent_pvm_time_s: parent_ms / 1000, parent_time_ms: parent_ms, min_delay_ms: 900, proposers: ids.iter().map(|n| n.0).collect() }, now);
            s.paused = false;
        });
        let id = p.submit_tx([3; 32], vec![1, 2, 3], 20 * MS);
        let id2 = p.submit_tx([4; 32], vec![4], 20 * MS);
        assert_eq!(p.txs_seen(&[[9; 32], [3; 32]]), vec![(id, [3; 32])]);
        assert!(p.txs_seen(&[[3; 32]]).is_empty(), "already dropped");
        std::thread::sleep(Duration::from_millis(500));
        let w = rec.0.lock().unwrap().clone();
        assert_eq!(w.iter().filter(|x| x.0 == 't').count(), 1, "only the unseen tx {id2} is pushed");
    }
}
