//! The bootstrapping polls of avalanchego v1.15.3
//! (`snow/consensus/snowman/bootstrapper`): [`Minority`] collects the
//! accepted frontier of a sample of beacons, [`Majority`] keeps the blocks
//! that beacons with more than half of the beacon weight report accepted,
//! and [`sample`] picks the frontier nodes by weight.
//!
//! Go's `GetPeers` pops from a `set.Set` (map order). Here
//! [`Requests::get_peers`] pops the smallest node IDs first; the order is not
//! part of the protocol. [`Requests::get_peers_exact`] takes the set a trace
//! recorded (differential tests).

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::{Id, NodeId};

/// `requests.go`
#[derive(Debug, Clone, Default)]
pub struct Requests {
    pub max_outstanding: usize,
    pending_send: BTreeSet<NodeId>,
    outstanding: HashSet<NodeId>,
}

impl Requests {
    fn new(max_outstanding: usize, pending: impl IntoIterator<Item = NodeId>) -> Requests {
        Requests { max_outstanding, pending_send: pending.into_iter().collect(), outstanding: HashSet::new() }
    }

    /// requests.go:19 GetPeers
    pub fn get_peers(&mut self) -> Vec<NodeId> {
        let n = self.num_to_send();
        let v: Vec<NodeId> = (0..n).filter_map(|_| self.pending_send.pop_first()).collect();
        self.outstanding.extend(v.iter().copied());
        v
    }

    /// GetPeers with the popped set given (it must be `num_to_send` pending nodes).
    pub fn get_peers_exact(&mut self, nodes: &[NodeId]) -> Result<(), String> {
        if nodes.len() != self.num_to_send() {
            return Err(format!("GetPeers count {} but the rule gives {}", nodes.len(), self.num_to_send()));
        }
        for n in nodes {
            if !self.pending_send.remove(n) {
                return Err(format!("{n:?} is not pending"));
            }
            self.outstanding.insert(*n);
        }
        Ok(())
    }

    fn num_to_send(&self) -> usize {
        let pending = self.outstanding.len();
        if pending >= self.max_outstanding {
            return 0;
        }
        (self.max_outstanding - pending).min(self.pending_send.len())
    }

    /// requests.go:38 recordResponse
    fn record_response(&mut self, node: &NodeId) -> bool {
        self.outstanding.remove(node)
    }

    /// requests.go:44 finished
    pub fn finished(&self) -> bool {
        self.pending_send.is_empty() && self.outstanding.is_empty()
    }

    pub fn is_outstanding(&self, node: &NodeId) -> bool {
        self.outstanding.contains(node)
    }
}

/// `minority.go`: the union of the frontiers that the frontier nodes report
/// (a failed request is an empty opinion).
#[derive(Debug, Clone, Default)]
pub struct Minority {
    pub req: Requests,
    received_set: HashSet<Id>,
    received: Option<Vec<Id>>,
}

impl Minority {
    pub fn new(frontier_nodes: impl IntoIterator<Item = NodeId>, max_outstanding: usize) -> Minority {
        Minority { req: Requests::new(max_outstanding, frontier_nodes), received_set: HashSet::new(), received: None }
    }

    /// minority.go:46 RecordOpinion; false: the node was not outstanding
    /// (Go logs an error and ignores it)
    pub fn record_opinion(&mut self, node: &NodeId, blk_ids: &[Id]) -> bool {
        if !self.req.record_response(node) {
            return false;
        }
        self.received_set.extend(blk_ids.iter().copied());
        if self.req.finished() {
            let mut v: Vec<Id> = self.received_set.iter().copied().collect();
            v.sort();
            self.received = Some(v);
        }
        true
    }

    /// minority.go:71 Result: (blocks, finalized)
    pub fn result(&self) -> (Vec<Id>, bool) {
        (self.received.clone().unwrap_or_default(), self.req.finished())
    }
}

/// `majority.go`: a block is accepted when beacons with at least
/// total/2 + 1 of the beacon weight report it accepted.
#[derive(Debug, Clone, Default)]
pub struct Majority {
    pub req: Requests,
    node_weights: HashMap<NodeId, u64>,
    received: HashMap<Id, u64>,
    accepted: Vec<Id>,
}

impl Majority {
    pub fn new(node_weights: HashMap<NodeId, u64>, max_outstanding: usize) -> Majority {
        Majority { req: Requests::new(max_outstanding, node_weights.keys().copied()), node_weights, received: HashMap::new(), accepted: vec![] }
    }

    /// majority.go:56 RecordOpinion. Ok(false): not outstanding (ignored);
    /// Err: a weight sum overflows (Go returns the error).
    pub fn record_opinion(&mut self, node: &NodeId, blk_ids: &[Id]) -> Result<bool, String> {
        if !self.req.record_response(node) {
            return Ok(false);
        }
        let w = self.node_weights.get(node).copied().unwrap_or(0);
        let uniq: HashSet<Id> = blk_ids.iter().copied().collect();
        for id in uniq {
            let e = self.received.entry(id).or_insert(0);
            *e = e.checked_add(w).ok_or("overflow")?;
        }
        if !self.req.finished() {
            return Ok(true);
        }
        let mut total = 0u64;
        for w in self.node_weights.values() {
            total = total.checked_add(*w).ok_or("overflow")?;
        }
        let required = total / 2 + 1;
        let mut acc: Vec<Id> = self.received.iter().filter(|(_, w)| **w >= required).map(|(id, _)| *id).collect();
        acc.sort();
        self.accepted.extend(acc);
        Ok(true)
    }

    /// majority.go:110 Result: (accepted blocks, finalized)
    pub fn result(&self) -> (Vec<Id>, bool) {
        (self.accepted.clone(), self.req.finished())
    }
}

/// `sampler.go` Sample: min(max_size, total weight) distinct weight units
/// drawn uniformly without replacement, each mapped to its key; the set of
/// keys (so at most `max_size`). `uniform(n)` returns a uniform value in
/// [0, n). Err when the total weight overflows.
pub fn sample(elements: &[(NodeId, u64)], max_size: usize, uniform: &mut dyn FnMut(u64) -> u64) -> Result<BTreeSet<NodeId>, String> {
    let mut total = 0u64;
    let mut cum = Vec::with_capacity(elements.len());
    for (_, w) in elements {
        total = total.checked_add(*w).ok_or("overflow")?;
        cum.push(total);
    }
    let count = (max_size as u64).min(total);
    // uniform without replacement over [0, total): a sparse Fisher-Yates
    let mut swapped: HashMap<u64, u64> = HashMap::new();
    let mut out = BTreeSet::new();
    for i in 0..count {
        let j = i + uniform(total - i);
        let vj = *swapped.get(&j).unwrap_or(&j);
        let vi = *swapped.get(&i).unwrap_or(&i);
        swapped.insert(j, vi);
        let unit = vj;
        let k = cum.partition_point(|c| *c <= unit);
        out.insert(elements[k].0);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_is_a_set_of_at_most_k_and_follows_weight() {
        let n = |i: u8| NodeId([i; 20]);
        let els = vec![(n(1), 1), (n(2), 0), (n(3), 1_000_000), (n(4), 5)];
        let mut x = 0x1234_5678_9abc_def0u64;
        let mut rng = |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % m
        };
        let mut hits = HashMap::new();
        for _ in 0..2000 {
            let s = sample(&els, 2, &mut rng).unwrap();
            assert!(!s.is_empty() && s.len() <= 2 && !s.contains(&n(2)));
            for k in s {
                *hits.entry(k).or_insert(0) += 1;
            }
        }
        assert!(hits[&n(3)] == 2000, "the heavy node is always in a sample of 2 units");
        // total weight 2 caps the units: both nodes every time
        let s = sample(&[(n(1), 1), (n(4), 1)], 20, &mut rng).unwrap();
        assert_eq!(s.len(), 2);
        assert!(sample(&[(n(1), u64::MAX), (n(4), 1)], 2, &mut rng).is_err());
    }
}
