//! The poll half of the stock snowman bootstrapper
//! (`snow/engine/snowman/bootstrap/bootstrapper.go` at v1.15.3), for one
//! chain: sample frontier nodes from the beacons by weight
//! (startBootstrapping, :246), ask them GetAcceptedFrontier (Minority), ask
//! every beacon GetAccepted on the union (Majority), and return the blocks
//! that beacons with more than half of the beacon weight call accepted. No
//! accepted block: start again (:311). The fetch and execute half lives in
//! the follower (it needs the store and the layers).
//!
//! A request that cannot be sent fails at once, as Go's sender does for a
//! node that is not connected (`snow/networking/sender/sender.go`).

use crate::sample::Rng;
use crate::wire::Wire;
use avanet::{Id, NodeId};
use snowman::bootstrapper::{sample, Majority, Minority};
use std::collections::HashMap;
use std::time::Duration;

/// bootstrapper.go:42
pub const MAX_OUTSTANDING_BROADCAST_REQUESTS: usize = 50;
const DEADLINE: Duration = Duration::from_secs(2);

pub struct BootPoll {
    pub chain: Id,
    beacons: Vec<(NodeId, u64)>,
    sample_k: usize,
    pub req: u32,
    req_lo: u32,
    req_hi: u32,
    mi: Minority,
    ma: Majority,
    /// the accepted blocks of the last finished poll
    pub done: Option<Vec<Id>>,
    pub(crate) restart: bool,
    pub rounds: u32,
    pub log: Vec<String>,
}

fn s(n: &NodeId) -> snowman::NodeId {
    snowman::NodeId(n.0)
}
fn a(n: &snowman::NodeId) -> NodeId {
    NodeId(n.0)
}

impl BootPoll {
    /// `sample_k`: chains/manager.go:1275 (K, capped at the beacon weight).
    pub fn new(chain: Id, beacons: Vec<(NodeId, u64)>, k: usize, req_lo: u32, req_hi: u32) -> BootPoll {
        let total: u64 = beacons.iter().map(|b| b.1).sum();
        let sample_k = (k as u64).min(total) as usize;
        BootPoll { chain, beacons, sample_k, req: req_lo, req_lo, req_hi, mi: Minority::default(), ma: Majority::default(), done: None, restart: false, rounds: 0, log: vec![] }
    }

    pub fn owns(&self, req: u32) -> bool {
        (self.req_lo..=self.req_hi).contains(&req)
    }

    /// startBootstrapping (bootstrapper.go:246)
    pub fn start(&mut self, net: &dyn Wire, rng: &mut Rng) {
        self.done = None;
        self.restart = false;
        self.rounds += 1;
        let ws: Vec<(snowman::NodeId, u64)> = self.beacons.iter().map(|(n, w)| (s(n), *w)).collect();
        let frontier = match sample(&ws, self.sample_k, &mut |n| rng.below(n)) {
            Ok(f) => f,
            Err(e) => {
                self.log.push(format!("BOOT {} sample failed: {e}", crate::follower::short(&self.chain)));
                return;
            }
        };
        self.log.push(format!("BOOT {} round {}: {} frontier nodes sampled from {} beacons", crate::follower::short(&self.chain), self.rounds, frontier.len(), ws.len()));
        self.mi = Minority::new(frontier, MAX_OUTSTANDING_BROADCAST_REQUESTS);
        self.ma = Majority::new(ws.into_iter().collect(), MAX_OUTSTANDING_BROADCAST_REQUESTS);
        if let (acc, true) = self.ma.result() {
            // no beacons (bootstrapper.go:274)
            self.done = Some(acc.iter().map(|i| Id(i.0)).collect());
            return;
        }
        self.req = if self.req >= self.req_hi { self.req_lo } else { self.req + 1 };
        self.send_or_finish(net);
    }

    /// sendBootstrappingMessagesOrFinish (bootstrapper.go:285), with the
    /// immediate failures of unsendable requests fed back in a loop.
    fn send_or_finish(&mut self, net: &dyn Wire) {
        loop {
            let peers = self.mi.req.get_peers();
            if !peers.is_empty() {
                let failed: Vec<_> = peers.iter().filter(|p| net.get_accepted_frontier(a(p), self.chain, self.req, DEADLINE) == 0).copied().collect();
                if failed.is_empty() {
                    return;
                }
                for f in failed {
                    self.mi.record_opinion(&f, &[]);
                }
                continue;
            }
            let (potential, fin) = self.mi.result();
            if !fin {
                return;
            }
            let peers = self.ma.req.get_peers();
            if !peers.is_empty() {
                let ids: Vec<Id> = potential.iter().map(|i| Id(i.0)).collect();
                let failed: Vec<_> = peers.iter().filter(|p| net.get_accepted(a(p), self.chain, self.req, DEADLINE, &ids) == 0).copied().collect();
                if failed.is_empty() {
                    return;
                }
                for f in failed {
                    let _ = self.ma.record_opinion(&f, &[]);
                }
                continue;
            }
            let (acc, fin) = self.ma.result();
            if !fin {
                return;
            }
            if acc.is_empty() {
                self.log.push(format!("BOOT {} restart: no blocks accepted ({} potential)", crate::follower::short(&self.chain), potential.len()));
                // Return to the event loop on total peer loss. A synchronous
                // restart here recurses forever if every request fails at once.
                self.restart = true;
                return;
            }
            self.log.push(format!("BOOT {} accepted by the beacon majority: {} of {} potential", crate::follower::short(&self.chain), acc.len(), potential.len()));
            self.done = Some(acc.iter().map(|i| Id(i.0)).collect());
            return;
        }
    }

    /// AcceptedFrontier (:325) or GetAcceptedFrontierFailed (:341, `id` None)
    pub fn on_frontier(&mut self, net: &dyn Wire, _rng: &mut Rng, from: NodeId, req: u32, id: Option<Id>) {
        if req != self.req || self.done.is_some() {
            return;
        }
        let v: Vec<snowman::Id> = id.map(|i| snowman::Id(i.0)).into_iter().collect();
        if self.mi.record_opinion(&s(&from), &v) {
            self.send_or_finish(net);
        }
    }

    /// Accepted (:357) or GetAcceptedFailed (:373, `ids` None)
    pub fn on_accepted(&mut self, net: &dyn Wire, _rng: &mut Rng, from: NodeId, req: u32, ids: Option<&[Id]>) {
        if req != self.req || self.done.is_some() {
            return;
        }
        let v: Vec<snowman::Id> = ids.unwrap_or(&[]).iter().map(|i| snowman::Id(i.0)).collect();
        match self.ma.record_opinion(&s(&from), &v) {
            Ok(true) => self.send_or_finish(net),
            Ok(false) => {}
            Err(e) => self.log.push(format!("BOOT {} majority: {e}", crate::follower::short(&self.chain))),
        }
    }

    /// A Failed event for this poll's request id: the phase is the one the
    /// node is outstanding in (the minority finishes before the majority asks).
    pub fn on_failed(&mut self, net: &dyn Wire, rng: &mut Rng, from: NodeId, req: u32) {
        if self.mi.req.is_outstanding(&s(&from)) {
            self.on_frontier(net, rng, from, req, None)
        } else {
            self.on_accepted(net, rng, from, req, None)
        }
    }

    pub fn beacon_weights(&self) -> HashMap<NodeId, u64> {
        self.beacons.iter().copied().collect()
    }
}
