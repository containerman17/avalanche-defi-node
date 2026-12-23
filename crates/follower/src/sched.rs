//! WHEN and TO WHOM: the one seam for the block puller.
//! The follower only wires: it reports peers up and down, round trips, each
//! new tip as a [`Slot`], answers; the [`Pacer`] thread runs the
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
/// only while a height is open.
pub struct Aimed {
    pub every: u64,
    slot: Option<Slot>,
    next0: u64,
    next_b: u64,
}

impl Aimed {
    pub fn new(every_ms: u64) -> Aimed {
        Aimed { every: every_ms * MS, slot: None, next0: 0, next_b: 0 }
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
    fn next(&mut self, now: u64) -> (Vec<Action>, u64) {
        let mut v = Vec::new();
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

pub struct PacerSt {
    stopped: bool,
    pub sched: Box<dyn Scheduler>,
    dirty: bool,
    /// no actions while the follower bootstraps
    pub paused: bool,
    /// the block the puller's PullQuery names
    pub name: Id,
    /// queries per peer since the last take (NSTAT)
    pub per_peer: HashMap<NodeId, u64>,
    pub queries: u64,
    /// write time - planned time of timer-due actions (ns), since the last take
    pub late: Vec<u64>,
}

/// The puller thread: calls `next` at the scheduler's wake time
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
                stopped: false,
                paused: true,
                name: Id([0; 32]),
                per_peer: HashMap::new(),
                queries: 0,
                late: vec![],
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
        step(self.req.try_update(Ordering::Relaxed, Ordering::Relaxed, |r| Some(step(r))).unwrap())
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

    pub fn start(self: &Arc<Self>, net: Arc<dyn Wire>) {
        let me = self.clone();
        std::thread::Builder::new().name("pacer".into()).spawn(move || me.run(net)).expect("pacer thread");
    }

    pub fn stop(&self) {
        self.with(|s| s.stopped = true);
    }

    fn run(&self, net: Arc<dyn Wire>) {
        // wake on time: no 50 us default timer slack on this thread
        unsafe {
            libc::prctl(libc::PR_SET_TIMERSLACK, 1 as libc::c_ulong, 0, 0, 0);
        }
        let mut planned = 0u64;
        let mut g = self.st.lock().unwrap();
        loop {
            if g.stopped { return }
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
            drop(g);
            let mut late = vec![];
            let mut per_peer: Vec<NodeId> = vec![];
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
            g = self.st.lock().unwrap();
            g.queries += per_peer.len() as u64;
            for p in per_peer {
                *g.per_peer.entry(p).or_default() += 1;
            }
            g.late.extend(late);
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

    #[derive(Default)]
    struct Rec(Mutex<Vec<(char, NodeId, u64, Id)>>, Mutex<Vec<Vec<u8>>>, std::sync::atomic::AtomicBool);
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
        fn app_gossip(&self, peers: &[NodeId], _: ChainId, bytes: &[u8]) -> Vec<(NodeId, u64)> {
            self.1.lock().unwrap().push(bytes.to_vec());
            let t = if self.2.load(Ordering::Relaxed) { 0 } else { avanet::now_ns() };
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

    #[test]
    fn single_ordered_gossip_without_retry_or_fallback() {
        use crate::{events::Target, network::Network, txout, BlockInfo, Shared, TxOut};
        let net = Arc::new(Rec::default());
        let shared = Arc::new(Shared::default());
        *shared.net.lock().unwrap() = Some(net.clone());
        let out = TxOut { shared: shared.clone(), chain: Network::Fuji.c_chain() };
        let a = alloy_primitives::hex!("02d082a869800101825208808080c0800101");
        let mut b = a;
        b[5] = 1;
        assert!(out.send_tx(&a).is_err());
        let set = pchain::ValidatorSet::new(&[(pchain::NodeId([9; 20]), 42)].into());
        *shared.target.lock().unwrap() = Some(Target {
            head: BlockInfo { height: 11, time_ms: 0, hash: [3; 32], parent: [4; 32], id: [5; 32], parent_id: [6; 32], backfill: false },
            parent_s: 0, child_p_height: 50, delay_ms: 700, validators: Arc::new(set),
        });
        assert!(out.is_preferred([5; 32], 50));
        assert!(!out.is_preferred([3; 32], 50));
        assert!(!out.is_preferred([5; 32], 51));
        assert!(out.submit(&[&a, &[0xff; 9]]).is_err());
        let mut wrong = b;
        wrong[4] = 0x6a;
        assert!(out.submit(&[&a, &wrong]).is_err());
        let result = out.submit(&[&a, &b, &a]).unwrap();
        assert_eq!(result.tip, 11);
        assert_eq!(result.writes.len(), 1);
        assert_eq!(result.writes[0].0, NodeId([9; 20]));
        let expected = txout::app_bytes(&[a, b, a].map(|raw| txout::gossip_entry(&raw).unwrap()));
        assert_eq!(&*net.1.lock().unwrap(), &[expected]);
        // The same validator wins every turn. Parent and proposer alone are insufficient.
        shared.target.lock().unwrap().as_mut().unwrap().parent_s = u64::MAX;
        assert!(out.submit_for(&[&a], [4; 32], [9; 20], 0).is_err());
        assert!(out.submit_for(&[&a], [3; 32], [8; 20], 0).is_err());
        assert!(out.submit_for(&[&a], [3; 32], [9; 20], 1).is_err());
        assert_eq!(net.1.lock().unwrap().len(), 1);
        assert!(out.submit_for(&[&a, &b], [3; 32], [9; 20], 0).unwrap().is_some());
        assert_eq!(net.1.lock().unwrap()[1], txout::app_bytes(&[a, b].map(|raw| txout::gossip_entry(&raw).unwrap())));
        net.2.store(true, Ordering::Relaxed);
        assert_eq!(out.submit_for(&[&a], [3; 32], [9; 20], 0).unwrap(), None);
        assert!(out.send_tx(&a).is_err());
        assert_eq!(net.1.lock().unwrap().len(), 4);
        assert_eq!(net.0.lock().unwrap().len(), 4);
    }

    /// The library scheduler on the pacer thread: the first burst query to
    /// the slot-0 proposer goes out at the planned time.
    #[test]
    fn pacer_writes_on_time() {
        let rec = Arc::new(Rec::default());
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
        std::thread::sleep(Duration::from_millis(500));
        p.stop();
        let w = rec.0.lock().unwrap().clone();
        let q0: Vec<u64> = w.iter().filter(|x| x.0 == 'q' && x.1 == ids[0]).map(|x| x.2).collect();
        assert!(w.iter().all(|x| x.0 != 'q' || x.3 == name), "queries name the given block");
        // first landing e + 1 ms, one-way 10 ms: written at e - 9 ms
        let first = q0[0] as i64 - (e as i64 - 9 * MS as i64);
        assert!((0..3_000_000).contains(&first), "first query {first} ns after its planned time");
        let mut late = std::mem::take(&mut p.st.lock().unwrap().late);
        let (p50, p99, max) = quantiles_us(&mut late);
        eprintln!("pacer: {} queries, lateness p50 {p50} p99 {p99} max {max} us", q0.len());
        assert!(max < 3000);
    }
}
