//! The follower part of the Snowman engine, `snow/engine/snowman/engine.go`
//! (v1.15.3) with `voter.go`, `issuer.go`, `memory_block.go`, `job/` and
//! `ancestor/`. It holds the consensus instance, the poll set, the block
//! requests, the blocked jobs and the unverified-block tree and cache.
//!
//! Left out because a follower that never proposes and is never queried does
//! not reach them: block building (Notify, buildBlocks, issueWithAncestors,
//! push queries), answers to PushQuery/PullQuery (sendChits), oracle blocks
//! (Options), partial sync, metrics and HealthCheck.
//!
//! Everything outside the engine goes through [`Env`]: the VM (get, verify,
//! accept, reject, set preference), the sender and the two samplers. The
//! library does no IO and reads no clock.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::bag::Bag;
use crate::ids::{Id, NodeId};
use crate::params::{Parameters, ParametersInvalid};
use crate::poll::PollSet;
use crate::topological::{Decision, Snowman};

/// engine.go:37 nonVerifiedCacheSize.
pub const NON_VERIFIED_CACHE_SIZE: usize = 64 * 1024 * 1024;

/// A block as the engine needs it. `size` is `len(blk.Bytes())`, used only
/// for the unverified-block cache bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub id: Id,
    pub parent: Id,
    pub height: u64,
    pub size: usize,
}

/// The world outside the engine. Call order matches Go, so a caller can apply
/// effects in place.
pub trait Env {
    /// VM.GetBlock: a block the VM has (accepted, or verified and processing).
    fn get_block(&mut self, id: &Id) -> Option<Block>;
    /// Block.Verify.
    fn verify(&mut self, blk: &Block) -> bool;
    /// Block.Accept, in consensus order.
    fn accept(&mut self, id: &Id);
    /// Block.Reject. Inside one accept, Go rejects in map order.
    fn reject(&mut self, id: &Id);
    /// VM.SetPreference.
    fn set_preference(&mut self, id: &Id);
    /// Sender.SendGet.
    fn send_get(&mut self, to: &NodeId, request_id: u32, block_id: &Id);
    /// Sender.SendPullQuery. `to` is a set (sorted, no repeats).
    fn send_pull_query(&mut self, to: &[NodeId], request_id: u32, block_id: &Id, requested_height: u64);
    /// Validators.Sample(subnet, k): k stake-weighted draws without
    /// replacement of stake units; a validator can appear more than once.
    /// None on error (not enough weight).
    fn sample(&mut self, k: usize) -> Option<Vec<NodeId>>;
    /// ConnectedValidators.ConnectedPercent, in [0, 1].
    fn connected_percent(&self) -> f64;
    /// ConnectedValidators.SampleValidator: any connected validator.
    fn sample_connected_validator(&mut self) -> Option<NodeId>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Request {
    node: NodeId,
    request_id: u32,
}

#[derive(Debug, Clone)]
enum Job {
    Issuer { node: NodeId, blk: Block },
    Voter { node: NodeId, request_id: u32, vote: Id },
}

#[derive(Debug)]
struct JobState {
    unresolved: usize,
    abandoned: bool,
    job: Job,
}

/// ancestor/tree.go.
#[derive(Debug, Default)]
struct AncestorTree {
    child_to_parent: HashMap<Id, Id>,
    parent_to_children: HashMap<Id, HashSet<Id>>,
}

impl AncestorTree {
    fn add(&mut self, id: Id, parent: Id) {
        self.child_to_parent.insert(id, parent);
        self.parent_to_children.entry(parent).or_default().insert(id);
    }
    fn has(&self, id: &Id) -> bool {
        self.child_to_parent.contains_key(id)
    }
    fn get_ancestor(&self, mut id: Id) -> Id {
        while let Some(p) = self.child_to_parent.get(&id) {
            id = *p;
        }
        id
    }
    fn remove(&mut self, id: &Id) {
        let Some(parent) = self.child_to_parent.remove(id) else { return };
        if let Some(c) = self.parent_to_children.get_mut(&parent) {
            c.remove(id);
            if c.is_empty() {
                self.parent_to_children.remove(&parent);
            }
        }
    }
    fn remove_descendants(&mut self, id: Id) {
        let mut stack = vec![id];
        while let Some(c) = stack.pop() {
            self.remove(&c);
            if let Some(gc) = self.parent_to_children.get(&c) {
                stack.extend(gc.iter().copied());
            }
        }
    }
    fn len(&self) -> usize {
        self.child_to_parent.len()
    }
}

/// lru.SizedCache over linked.Hashmap: Get and Put move the key to the back,
/// eviction takes from the front.
#[derive(Debug)]
struct SizedLru {
    max: usize,
    current: usize,
    order: VecDeque<Id>,
    map: HashMap<Id, (Block, usize)>,
}

impl SizedLru {
    fn entry_size(b: &Block) -> usize {
        32 + b.size + 8 // engine.go cachedBlockSize: IDLen + len(bytes) + PointerOverhead
    }
    fn touch(&mut self, id: &Id) {
        if let Some(i) = self.order.iter().position(|x| x == id) {
            self.order.remove(i);
        }
        self.order.push_back(*id);
    }
    fn get(&mut self, id: &Id) -> Option<Block> {
        let b = self.map.get(id)?.0;
        self.touch(id);
        Some(b)
    }
    fn peek(&self, id: &Id) -> Option<Block> {
        self.map.get(id).map(|e| e.0)
    }
    fn evict(&mut self, id: &Id) {
        if let Some((_, s)) = self.map.remove(id) {
            self.current -= s;
            if let Some(i) = self.order.iter().position(|x| x == id) {
                self.order.remove(i);
            }
        }
    }
    fn put(&mut self, blk: Block) {
        let size = Self::entry_size(&blk);
        if size > self.max {
            self.map.clear();
            self.order.clear();
            self.current = 0;
            return;
        }
        self.evict(&blk.id);
        while self.current > self.max - size {
            let old = self.order.pop_front().unwrap();
            let (_, s) = self.map.remove(&old).unwrap();
            self.current -= s;
        }
        self.map.insert(blk.id, (blk, size));
        self.order.push_back(blk.id);
        self.current += size;
    }
}

/// Counters that Go exposes as metrics, for tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineStats {
    pub requests: usize,
    pub pending: usize,
    pub blockers: usize,
    pub non_verifieds: usize,
    pub polls: usize,
}

pub struct Engine {
    params: Parameters,
    consensus: Snowman,
    request_id: u32,
    polls: PollSet,
    blk_reqs: HashMap<Request, Id>,
    blk_reqs_by_id: HashMap<Id, Request>,
    pending: HashMap<Id, Block>,
    unverified: AncestorTree,
    unverified_cache: SizedLru,
    validators: HashSet<NodeId>,
    accepted_frontiers: HashMap<NodeId, (Id, u64)>,
    dependents: HashMap<Id, Vec<usize>>,
    jobs: Vec<Option<JobState>>,
    free_jobs: Vec<usize>,
    /// Parents of processing blocks, for memoryBlock.Accept.
    parents: HashMap<Id, Id>,
}

impl Engine {
    /// Engine.New + Engine.Start for a last accepted block that is not an
    /// oracle block. `validators` feeds the accepted-frontier tracker (Go
    /// registers it as a validator set listener).
    pub fn start(
        env: &mut dyn Env,
        params: Parameters,
        last_accepted: (Id, u64),
        start_request_id: u32,
        validators: impl IntoIterator<Item = NodeId>,
    ) -> Result<Engine, ParametersInvalid> {
        let consensus = Snowman::new(params, last_accepted)?;
        let e = Engine {
            params,
            consensus,
            request_id: start_request_id,
            polls: PollSet::new(params.alpha_preference, params.alpha_confidence),
            blk_reqs: HashMap::new(),
            blk_reqs_by_id: HashMap::new(),
            pending: HashMap::new(),
            unverified: AncestorTree::default(),
            unverified_cache: SizedLru { max: NON_VERIFIED_CACHE_SIZE, current: 0, order: VecDeque::new(), map: HashMap::new() },
            validators: validators.into_iter().collect(),
            accepted_frontiers: HashMap::new(),
            dependents: HashMap::new(),
            jobs: Vec::new(),
            free_jobs: Vec::new(),
            parents: HashMap::new(),
        };
        env.set_preference(&last_accepted.0);
        Ok(e)
    }

    pub fn consensus(&self) -> &Snowman {
        &self.consensus
    }

    pub fn request_id(&self) -> u32 {
        self.request_id
    }

    pub fn stats(&self) -> EngineStats {
        EngineStats {
            requests: self.blk_reqs.len(),
            pending: self.pending.len(),
            blockers: self.dependents.len(),
            non_verifieds: self.unverified.len(),
            polls: self.polls.len(),
        }
    }

    /// tracker.Accepted OnValidatorAdded.
    pub fn validator_added(&mut self, node: NodeId) {
        self.validators.insert(node);
    }

    /// tracker.Accepted OnValidatorRemoved.
    pub fn validator_removed(&mut self, node: &NodeId) {
        self.validators.remove(node);
        self.accepted_frontiers.remove(node);
    }

    /// engine.go:158 Gossip, called every 100 ms (DefaultFrontierPollFrequency).
    pub fn gossip(&mut self, env: &mut dyn Env) {
        if self.consensus.num_processing() != 0 {
            self.repoll(env);
            return;
        }
        let Some(vdr) = env.sample_connected_validator() else { return };
        let (pref, pref_h) = self.consensus.preference();
        let Some(next) = pref_h.checked_add(1) else { return };
        self.request_id = self.request_id.wrapping_add(1);
        env.send_pull_query(&[vdr], self.request_id, &pref, next);
    }

    /// engine.go:210 Put. `blk` is None when ParseBlock failed.
    pub fn put(&mut self, env: &mut dyn Env, node: NodeId, request_id: u32, blk: Option<Block>) {
        let Some(blk) = blk else {
            return self.get_failed(env, node, request_id);
        };
        if let Some(expected) = self.blk_reqs.get(&Request { node, request_id }) {
            if *expected != blk.id {
                return self.get_failed(env, node, request_id);
            }
        }
        self.issue_from(env, node, blk);
    }

    /// engine.go:281 GetFailed.
    pub fn get_failed(&mut self, env: &mut dyn Env, node: NodeId, request_id: u32) {
        let Some(blk_id) = self.blk_reqs_delete_key(&Request { node, request_id }) else { return };
        self.resolve(env, blk_id, false);
    }

    /// engine.go:362 Chits.
    pub fn chits(&mut self, env: &mut dyn Env, node: NodeId, request_id: u32, preferred_id_at_height: Id, accepted_id: Id, accepted_height: u64) {
        if self.validators.contains(&node) {
            self.accepted_frontiers.insert(node, (accepted_id, accepted_height));
        }
        self.issue_from_by_id(env, node, preferred_id_at_height);
        let job = Job::Voter { node, request_id, vote: preferred_id_at_height };
        let deps: Vec<Id> = if self.can_depend_on(&preferred_id_at_height) { vec![preferred_id_at_height] } else { vec![] };
        self.schedule(env, job, &deps);
    }

    /// engine.go:399 QueryFailed.
    pub fn query_failed(&mut self, env: &mut dyn Env, node: NodeId, request_id: u32) {
        if let Some((la, la_h)) = self.accepted_frontiers.get(&node).copied() {
            return self.chits(env, node, request_id, la, la, la_h);
        }
        self.schedule(env, Job::Voter { node, request_id, vote: Id::EMPTY }, &[]);
    }

    // ---- internals, in engine.go order ----

    fn repoll(&mut self, env: &mut dyn Env) {
        let (pref, _) = self.consensus.preference();
        for _ in self.polls.len()..self.params.concurrent_repolls {
            self.send_query(env, pref);
        }
    }

    fn issue_from_by_id(&mut self, env: &mut dyn Env, node: NodeId, blk_id: Id) {
        match self.get_block(env, &blk_id) {
            Some(blk) => self.issue_from(env, node, blk),
            None => self.send_request(env, node, blk_id),
        }
    }

    fn issue_from(&mut self, env: &mut dyn Env, node: NodeId, mut blk: Block) {
        let mut blk_id = blk.id;
        while self.should_issue_block(&blk) {
            self.issue(env, node, blk);
            blk_id = blk.parent;
            match self.get_block(env, &blk_id) {
                Some(b) => blk = b,
                None => return self.send_request(env, node, blk_id),
            }
        }
        self.blk_reqs_delete_value(&blk_id);
        if !self.pending.contains_key(&blk_id) {
            self.resolve(env, blk_id, false);
        }
    }

    fn issue(&mut self, env: &mut dyn Env, node: NodeId, blk: Block) {
        self.pending.insert(blk.id, blk);
        self.blk_reqs_delete_value(&blk.id);
        let deps: Vec<Id> = if !self.can_issue_child_on(&blk.parent) { vec![blk.parent] } else { vec![] };
        self.schedule(env, Job::Issuer { node, blk }, &deps);
    }

    fn send_request(&mut self, env: &mut dyn Env, node: NodeId, blk_id: Id) {
        if self.blk_reqs_by_id.contains_key(&blk_id) {
            return;
        }
        self.request_id = self.request_id.wrapping_add(1);
        let req = Request { node, request_id: self.request_id };
        if let Some(old) = self.blk_reqs.remove(&req) {
            self.blk_reqs_by_id.remove(&old);
        }
        self.blk_reqs.insert(req, blk_id);
        self.blk_reqs_by_id.insert(blk_id, req);
        env.send_get(&node, self.request_id, &blk_id);
    }

    fn send_query(&mut self, env: &mut dyn Env, blk_id: Id) {
        // abortDueToInsufficientConnectedStake, float64 as in Go.
        if env.connected_percent() < self.params.alpha_confidence as f64 / self.params.k as f64 {
            return;
        }
        let Some(vdrs) = env.sample(self.params.k) else { return };
        let (_, pref_h) = self.consensus.preference();
        let Some(next) = pref_h.checked_add(1) else { return };
        let vdr_bag = Bag::of(&vdrs);
        self.request_id = self.request_id.wrapping_add(1);
        if !self.polls.add(self.request_id, vdr_bag) {
            return;
        }
        let mut set = vdrs;
        set.sort();
        set.dedup();
        env.send_pull_query(&set, self.request_id, &blk_id, next);
    }

    fn deliver(&mut self, env: &mut dyn Env, node: NodeId, blk: Block) {
        let _ = node;
        self.pending.remove(&blk.id);
        if !self.can_issue_child_on(&blk.parent) || self.consensus.is_processing(&blk.id) {
            return self.resolve(env, blk.id, false);
        }
        if !self.add_unverified_block_to_consensus(env, blk) {
            return self.resolve(env, blk.id, false);
        }
        let (pref, _) = self.consensus.preference();
        env.set_preference(&pref);
        if self.consensus.is_preferred(&blk.id) {
            self.send_query(env, blk.id);
        }
        self.resolve(env, blk.id, true);
        if self.consensus.num_processing() == 0 {
            return;
        }
        self.repoll(env);
    }

    fn mark_as_unverified(&mut self, blk: Block) {
        if self.consensus.is_processing(&blk.id) {
            return;
        }
        if self.unverified.has(&blk.parent) || self.consensus.is_processing(&blk.parent) {
            self.unverified.add(blk.id, blk.parent);
            self.unverified_cache.put(blk);
        }
    }

    fn add_unverified_block_to_consensus(&mut self, env: &mut dyn Env, blk: Block) -> bool {
        if !env.verify(&blk) {
            self.mark_as_unverified(blk);
            return false;
        }
        self.unverified.remove(&blk.id);
        self.unverified_cache.evict(&blk.id);
        self.consensus.add(blk.id, blk.parent, blk.height).expect("engine checked the parent and duplicates");
        self.parents.insert(blk.id, blk.parent);
        true
    }

    fn get_processing_ancestor(&mut self, initial: Id) -> Option<Id> {
        let mut bubbled = self.unverified.get_ancestor(initial);
        loop {
            if self.consensus.is_processing(&bubbled) {
                return Some(bubbled);
            }
            let blk = self.unverified_cache.get(&bubbled)?;
            if self.is_decided(&blk) {
                return None;
            }
            bubbled = blk.parent;
        }
    }

    fn should_issue_block(&self, blk: &Block) -> bool {
        if self.is_decided(blk) {
            return false;
        }
        !self.pending.contains_key(&blk.id) && !self.consensus.is_processing(&blk.id)
    }

    fn can_depend_on(&self, id: &Id) -> bool {
        self.pending.contains_key(id) || self.blk_reqs_by_id.contains_key(id)
    }

    fn can_issue_child_on(&self, parent: &Id) -> bool {
        self.consensus.last_accepted().0 == *parent || self.consensus.is_processing(parent)
    }

    fn is_decided(&self, blk: &Block) -> bool {
        let (la, la_h) = self.consensus.last_accepted();
        if blk.height <= la_h {
            return true;
        }
        blk.height - 1 == la_h && blk.parent != la
    }

    fn get_block(&mut self, env: &mut dyn Env, id: &Id) -> Option<Block> {
        if let Some(b) = self.pending.get(id) {
            return Some(*b);
        }
        if let Some(b) = self.unverified_cache.get(id) {
            return Some(b);
        }
        env.get_block(id)
    }

    fn blk_reqs_delete_key(&mut self, req: &Request) -> Option<Id> {
        let id = self.blk_reqs.remove(req)?;
        self.blk_reqs_by_id.remove(&id);
        Some(id)
    }

    fn blk_reqs_delete_value(&mut self, id: &Id) {
        if let Some(req) = self.blk_reqs_by_id.remove(id) {
            self.blk_reqs.remove(&req);
        }
    }

    // ---- job scheduler (job/scheduler.go) ----

    fn schedule(&mut self, env: &mut dyn Env, job: Job, deps: &[Id]) {
        if deps.is_empty() {
            return self.execute(env, job, false);
        }
        let state = JobState { unresolved: deps.len(), abandoned: false, job };
        let slot = match self.free_jobs.pop() {
            Some(i) => {
                self.jobs[i] = Some(state);
                i
            }
            None => {
                self.jobs.push(Some(state));
                self.jobs.len() - 1
            }
        };
        for d in deps {
            self.dependents.entry(*d).or_default().push(slot);
        }
    }

    /// Fulfill (true) or Abandon (false).
    fn resolve(&mut self, env: &mut dyn Env, dep: Id, fulfilled: bool) {
        let Some(slots) = self.dependents.remove(&dep) else { return };
        for slot in slots {
            let st = self.jobs[slot].as_mut().unwrap();
            st.unresolved -= 1;
            if !fulfilled {
                st.abandoned = true;
            }
            if st.unresolved > 0 {
                continue;
            }
            let st = self.jobs[slot].take().unwrap();
            self.free_jobs.push(slot);
            self.execute(env, st.job, st.abandoned);
        }
    }

    fn execute(&mut self, env: &mut dyn Env, job: Job, abandoned: bool) {
        match job {
            Job::Issuer { node, blk } => {
                if !abandoned {
                    return self.deliver(env, node, blk);
                }
                self.pending.remove(&blk.id);
                self.mark_as_unverified(blk);
                self.resolve(env, blk.id, false);
            }
            Job::Voter { node, request_id, vote } => {
                let target = if vote != Id::EMPTY { self.get_processing_ancestor(vote) } else { None };
                let polls = &mut self.polls;
                let consensus = &self.consensus;
                let get_parent = |id: &Id| consensus.get_parent(id);
                let results = match target {
                    Some(v) => polls.vote(request_id, &node, v, &get_parent),
                    None => polls.drop_vote(request_id, &node, &get_parent),
                };
                if results.is_empty() {
                    return;
                }
                for result in &results {
                    for d in self.consensus.record_poll(result) {
                        match d {
                            Decision::Accepted(id) => {
                                let parent = self.parents.remove(&id).unwrap();
                                self.unverified.remove_descendants(parent);
                                env.accept(&id);
                            }
                            Decision::Rejected(id) => {
                                self.parents.remove(&id);
                                self.unverified.remove_descendants(id);
                                env.reject(&id);
                            }
                        }
                    }
                }
                let (pref, _) = self.consensus.preference();
                env.set_preference(&pref);
                if self.consensus.num_processing() == 0 {
                    return;
                }
                self.repoll(env);
            }
        }
    }

    /// The block the Get (node, request_id) asked for, if it is outstanding.
    pub fn expected(&self, node: NodeId, request_id: u32) -> Option<Id> {
        self.blk_reqs.get(&Request { node, request_id }).copied()
    }

    /// What `put` will do with `blk` from (node, request_id), for a log line:
    /// the expected block of that request, and why it may not be issued.
    #[doc(hidden)]
    pub fn put_note(&self, node: NodeId, request_id: u32, blk: &Block) -> String {
        let exp = match self.blk_reqs.get(&Request { node, request_id }) {
            None => "none",
            Some(e) if *e == blk.id => "same",
            Some(_) => "other",
        };
        format!(
            "expected {exp} decided {} pending {} processing {} child_ok {} requested {} unverified {} parent_deps {}",
            self.is_decided(blk),
            self.pending.contains_key(&blk.id),
            self.consensus.is_processing(&blk.id),
            self.can_issue_child_on(&blk.parent),
            self.blk_reqs_by_id.contains_key(&blk.id),
            self.unverified.has(&blk.id),
            self.dependents.get(&blk.parent).map_or(0, |v| v.len()),
        )
    }

    #[doc(hidden)]
    pub fn unverified_cache_contains(&self, id: &Id) -> bool {
        self.unverified_cache.peek(id).is_some()
    }
}
