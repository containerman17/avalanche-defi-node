//! The engine's poll set, `snow/consensus/snowman/poll/set.go` with the
//! early-termination poll of `early_term_traversal.go`, `graph.go` and
//! `prefix.go` (the factory the engine uses, engine.go:113 in v1.15.3).
//!
//! A poll holds the sampled validators as a bag (a validator sampled n times
//! counts n votes). A response moves the validator's whole count to the voted
//! block; a drop (timeout, failed query, unusable answer) removes it. The set
//! hands results out strictly in the order the polls were created: a finished
//! poll waits behind an older unfinished one.
//!
//! Early termination looks at the processing tree through `get_parent`
//! (Go: `Topological.GetParent`), read at the moment of each vote or drop.
//! The Go code reads the clock only for metrics, so no time is needed here.

use std::collections::{HashMap, VecDeque};

use crate::bag::Bag;
use crate::ids::{Id, NodeId};

#[derive(Debug, Clone)]
struct EarlyTermPoll {
    votes: Bag<Id>,
    polled: Bag<NodeId>,
    finished: bool,
}

#[derive(Debug, Clone)]
pub struct PollSet {
    alpha_preference: usize,
    alpha_confidence: usize,
    /// Insertion order, like Go's linked.Hashmap.
    polls: VecDeque<(u32, EarlyTermPoll)>,
}

impl PollSet {
    pub fn new(alpha_preference: usize, alpha_confidence: usize) -> PollSet {
        PollSet { alpha_preference, alpha_confidence, polls: VecDeque::new() }
    }

    /// set.go Add: false when the request ID is already in use.
    pub fn add(&mut self, request_id: u32, vdrs: Bag<NodeId>) -> bool {
        if self.polls.iter().any(|(r, _)| *r == request_id) {
            return false;
        }
        self.polls.push_back((request_id, EarlyTermPoll { votes: Bag::new(), polled: vdrs, finished: false }));
        true
    }

    pub fn len(&self) -> usize {
        self.polls.len()
    }

    pub fn is_empty(&self) -> bool {
        self.polls.is_empty()
    }

    /// set.go Vote: returns the results of all polls that are now finished,
    /// oldest first.
    pub fn vote(&mut self, request_id: u32, vdr: &NodeId, vote: Id, get_parent: &dyn Fn(&Id) -> Option<Id>) -> Vec<Bag<Id>> {
        let (ap, ac) = (self.alpha_preference, self.alpha_confidence);
        let Some((_, p)) = self.polls.iter_mut().find(|(r, _)| *r == request_id) else {
            return Vec::new();
        };
        let count = p.polled.count(vdr);
        p.polled.remove(vdr);
        p.votes.add_count(vote, count);
        if !p.finished(ap, ac, get_parent) {
            return Vec::new();
        }
        self.process_finished_polls(get_parent)
    }

    /// set.go Drop.
    pub fn drop_vote(&mut self, request_id: u32, vdr: &NodeId, get_parent: &dyn Fn(&Id) -> Option<Id>) -> Vec<Bag<Id>> {
        let (ap, ac) = (self.alpha_preference, self.alpha_confidence);
        let Some((_, p)) = self.polls.iter_mut().find(|(r, _)| *r == request_id) else {
            return Vec::new();
        };
        p.polled.remove(vdr);
        if !p.finished(ap, ac, get_parent) {
            return Vec::new();
        }
        self.process_finished_polls(get_parent)
    }

    fn process_finished_polls(&mut self, get_parent: &dyn Fn(&Id) -> Option<Id>) -> Vec<Bag<Id>> {
        let (ap, ac) = (self.alpha_preference, self.alpha_confidence);
        let mut results = Vec::new();
        while let Some((_, p)) = self.polls.front_mut() {
            if !p.finished(ap, ac, get_parent) {
                break;
            }
            let (_, p) = self.polls.pop_front().unwrap();
            results.push(p.votes);
        }
        results
    }
}

impl EarlyTermPoll {
    /// early_term_traversal.go Finished. Sticky once true.
    fn finished(&mut self, ap: usize, ac: usize, get_parent: &dyn Fn(&Id) -> Option<Id>) -> bool {
        if self.finished {
            return true;
        }
        let remaining = self.polled.len();
        if remaining == 0 {
            self.finished = true;
            return true; // Case 1
        }
        let received = self.votes.len();
        if received + remaining < ap {
            self.finished = true;
            return true; // Case 2
        }
        let counts = vote_counts_for_ids_and_prefixes(&self.votes, get_parent);
        let should_terminate = |freq: usize| {
            let max_possible = freq + remaining;
            max_possible < ap || (freq >= ap && max_possible < ac) || freq >= ac
        };
        if !counts.is_empty() && counts.iter().all(|&c| should_terminate(c)) {
            self.finished = true;
        }
        self.finished
    }
}

/// buildVoteGraph + computeTransitiveVoteCountGraph +
/// computeTransitiveVotesForPrefixes + aggregateVotesFromPrefixesAndIDs.
fn vote_counts_for_ids_and_prefixes(votes: &Bag<Id>, get_parent: &dyn Fn(&Id) -> Option<Id>) -> Vec<usize> {
    // Vertices: every voted ID and its ancestors as far as get_parent knows.
    let mut vertices: HashMap<Id, ()> = HashMap::new();
    for id in votes.list() {
        let mut id = *id;
        loop {
            if vertices.contains_key(&id) {
                break;
            }
            vertices.insert(id, ());
            match get_parent(&id) {
                Some(p) => id = p,
                None => break,
            }
        }
    }
    // Parent links inside the graph.
    let mut parent_of: HashMap<Id, Id> = HashMap::new();
    let mut children: HashMap<Id, Vec<Id>> = HashMap::new();
    for id in vertices.keys() {
        if let Some(p) = get_parent(id) {
            if vertices.contains_key(&p) {
                parent_of.insert(*id, p);
                children.entry(p).or_default().push(*id);
            }
        }
    }
    // Transitive counts: own votes plus all descendants' votes.
    let mut transitive: Bag<Id> = votes.clone();
    let mut pending: HashMap<Id, usize> = vertices.keys().map(|id| (*id, children.get(id).map_or(0, |c| c.len()))).collect();
    let mut leaves: Vec<Id> = pending.iter().filter(|(_, n)| **n == 0).map(|(id, _)| *id).collect();
    while let Some(leaf) = leaves.pop() {
        if let Some(p) = parent_of.get(&leaf) {
            let c = transitive.count(&leaf);
            transitive.add_count(*p, c);
            let n = pending.get_mut(p).unwrap();
            *n -= 1;
            if *n == 0 {
                leaves.push(*p);
            }
        }
    }

    let mut out: Vec<usize> = transitive.iter().map(|(_, c)| c).collect();
    for kids in children.values() {
        let mut members = kids.clone();
        members.sort();
        members.dedup();
        prefix_counts(&members, 0, &transitive, &mut out);
    }
    out
}

/// prefix.go longestSharedPrefixes + bifurcationsWithCommonPrefix: for every
/// group of sibling IDs that splits at bit `i > 0`, the sum of the group's
/// transitive votes.
fn prefix_counts(members: &[Id], start: usize, transitive: &Bag<Id>, out: &mut Vec<usize>) {
    if members.len() < 2 {
        return;
    }
    let mut i = start;
    let (zero, one): (Vec<Id>, Vec<Id>) = loop {
        let (z, o): (Vec<Id>, Vec<Id>) = members.iter().partition(|id| id.bit(i) == 0);
        if !z.is_empty() && !o.is_empty() {
            break (z, o);
        }
        i += 1;
    };
    if i > 0 {
        out.push(members.iter().map(|id| transitive.count(id)).sum());
    }
    prefix_counts(&zero, i + 1, transitive, out);
    prefix_counts(&one, i + 1, transitive, out);
}
