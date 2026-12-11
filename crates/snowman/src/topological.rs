//! Snowman consensus, `snow/consensus/snowman/topological.go` and
//! `snowman_block.go` (avalanchego v1.15.3), without metrics and logs.
//!
//! The Go code reports accept and reject through `Block.Accept/Reject`
//! callbacks; here `record_poll` returns them as a list in the order Go calls
//! them. Go iterates a map when it rejects the siblings and descendants of an
//! accepted block, so the order of rejects inside one accept is random in Go;
//! here it is the order in which the children were added (stable).

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::bag::Bag;
use crate::ids::Id;
use crate::params::{Parameters, ParametersInvalid};
use crate::tree::Tree;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Decision {
    Accepted(Id),
    Rejected(Id),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddError {
    /// `errDuplicateAdd`: the block is already processing.
    DuplicateAdd,
    /// `errUnknownParentBlock`: the parent is neither processing nor the last accepted block.
    UnknownParentBlock,
}

impl fmt::Display for AddError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AddError::DuplicateAdd => "duplicate block add",
            AddError::UnknownParentBlock => "unknown parent block",
        })
    }
}

impl std::error::Error for AddError {}

#[derive(Clone, Copy, Debug)]
struct BlockInfo {
    parent: Id,
    height: u64,
}

#[derive(Debug)]
struct SnowmanBlock {
    /// None for the block given to `new` (Go: `blk == nil`).
    blk: Option<BlockInfo>,
    /// v1.15.3 snowman_block.go keeps the height here.
    height: u64,
    should_falter: bool,
    sb: Option<Tree>,
    /// Children in the order they were added (Go: a map).
    children: Vec<Id>,
}

#[derive(Default)]
struct KahnNode {
    in_degree: i64,
    votes: Bag<Id>,
}

#[derive(Debug)]
pub struct Snowman {
    params: Parameters,
    last_accepted_id: Id,
    last_accepted_height: u64,
    blocks: HashMap<Id, SnowmanBlock>,
    preferred_ids: HashSet<Id>,
    preferred_heights: HashMap<u64, Id>,
    preference: Id,
    poll_number: u64,
}

impl Snowman {
    /// `Topological.Initialize`. Fails like Go when the parameters are invalid.
    pub fn new(params: Parameters, last_accepted: (Id, u64)) -> Result<Snowman, ParametersInvalid> {
        params.verify()?;
        let (id, height) = last_accepted;
        let mut blocks = HashMap::new();
        blocks.insert(id, SnowmanBlock { blk: None, height, should_falter: false, sb: None, children: Vec::new() });
        Ok(Snowman {
            params,
            last_accepted_id: id,
            last_accepted_height: height,
            blocks,
            preferred_ids: HashSet::new(),
            preferred_heights: HashMap::new(),
            preference: id,
            poll_number: 0,
        })
    }

    pub fn params(&self) -> &Parameters {
        &self.params
    }

    pub fn num_processing(&self) -> usize {
        self.blocks.len() - 1
    }

    /// Number of `record_poll` calls so far (Go: `pollNumber`).
    pub fn poll_number(&self) -> u64 {
        self.poll_number
    }

    fn decided(&self, b: &SnowmanBlock) -> bool {
        match b.blk {
            None => true,
            Some(info) => info.height <= self.last_accepted_height,
        }
    }

    /// `Topological.Add`. The caller has verified the block, its parent is
    /// processing or last accepted, and `height` is the parent's height + 1.
    pub fn add(&mut self, id: Id, parent: Id, height: u64) -> Result<(), AddError> {
        if self.is_processing(&id) {
            return Err(AddError::DuplicateAdd);
        }
        let params = self.params;
        let parent_node = self.blocks.get_mut(&parent).ok_or(AddError::UnknownParentBlock)?;
        // snowmanBlock.AddChild
        match parent_node.sb.as_mut() {
            None => parent_node.sb = Some(Tree::new(&params, id)),
            Some(sb) => sb.add(id),
        }
        if !parent_node.children.contains(&id) {
            parent_node.children.push(id);
        }
        self.blocks.insert(id, SnowmanBlock { blk: Some(BlockInfo { parent, height }), height, should_falter: false, sb: None, children: Vec::new() });
        if self.preference == parent {
            self.preference = id;
            self.preferred_ids.insert(id);
            self.preferred_heights.insert(height, id);
        }
        Ok(())
    }

    /// `Topological.Processing`.
    pub fn is_processing(&self, id: &Id) -> bool {
        *id != self.last_accepted_id && self.blocks.contains_key(id)
    }

    /// `Topological.IsPreferred`.
    pub fn is_preferred(&self, id: &Id) -> bool {
        *id == self.last_accepted_id || self.preferred_ids.contains(id)
    }

    pub fn last_accepted(&self) -> (Id, u64) {
        (self.last_accepted_id, self.last_accepted_height)
    }

    /// v1.15.3 `Preference() (ids.ID, uint64)`: the tip of the preferred chain and its height.
    pub fn preference(&self) -> (Id, u64) {
        (self.preference, self.blocks[&self.preference].height)
    }

    /// `Topological.PreferenceAtHeight`.
    pub fn preference_at_height(&self, height: u64) -> Option<Id> {
        if height == self.last_accepted_height {
            return Some(self.last_accepted_id);
        }
        self.preferred_heights.get(&height).copied()
    }

    /// `Topological.GetParent` (used by the poll's early termination): known
    /// for processing blocks and for a last accepted block that was accepted
    /// here, unknown for the block given to `new`.
    pub fn get_parent(&self, id: &Id) -> Option<Id> {
        self.blocks.get(id).and_then(|b| b.blk).map(|b| b.parent)
    }

    /// `Topological.RecordPoll`. The bag holds at most K votes (the engine
    /// never gives more); with more than `2*AlphaPreference - 1` votes Go's
    /// result depends on map order.
    pub fn record_poll(&mut self, votes: &Bag<Id>) -> Vec<Decision> {
        self.poll_number += 1;
        let mut decisions = Vec::new();

        let mut vote_stack: Vec<(Id, Bag<Id>)> = Vec::new();
        if votes.len() >= self.params.alpha_preference {
            let (mut kahn, leaves) = self.calculate_in_degree(votes);
            vote_stack = self.push_votes(&mut kahn, leaves);
        }

        let preferred = self.vote(vote_stack, &mut decisions);

        if self.preferred_ids.contains(&preferred) {
            return decisions;
        }

        self.preferred_ids.clear();
        self.preferred_heights.clear();
        self.preference = preferred;

        // Walk down to the last accepted block.
        let mut cur = preferred;
        loop {
            let block = &self.blocks[&cur];
            if self.decided(block) {
                break;
            }
            let info = block.blk.unwrap();
            self.preferred_ids.insert(cur);
            self.preferred_heights.insert(info.height, cur);
            cur = info.parent;
        }
        // Walk up along the preferred children.
        let mut cur = preferred;
        while let Some(sb) = self.blocks[&cur].sb.as_ref() {
            let next = sb.preference();
            self.preference = next;
            self.preferred_ids.insert(next);
            let h = self.blocks[&next].blk.unwrap().height;
            self.preferred_heights.insert(h, next);
            cur = next;
        }
        decisions
    }

    /// topological.go calculateInDegree.
    fn calculate_in_degree(&self, votes: &Bag<Id>) -> (HashMap<Id, KahnNode>, HashSet<Id>) {
        let mut kahn: HashMap<Id, KahnNode> = HashMap::new();
        let mut leaves: HashSet<Id> = HashSet::new();
        for (vote, num_votes) in votes.iter() {
            let Some(voted) = self.blocks.get(vote) else { continue };
            if self.decided(voted) {
                continue;
            }
            let mut parent_id = voted.blk.unwrap().parent;
            let previously_seen = kahn.contains_key(&parent_id);
            kahn.entry(parent_id).or_default().votes.add_count(*vote, num_votes);
            if previously_seen {
                continue;
            }
            leaves.insert(parent_id);
            loop {
                let n = &self.blocks[&parent_id];
                if self.decided(n) {
                    break;
                }
                parent_id = n.blk.unwrap().parent;
                let seen = kahn.contains_key(&parent_id);
                kahn.entry(parent_id).or_default().in_degree += 1;
                if seen {
                    leaves.remove(&parent_id);
                    break;
                }
            }
        }
        (kahn, leaves)
    }

    /// topological.go pushVotes.
    fn push_votes(&self, kahn: &mut HashMap<Id, KahnNode>, mut leaves: HashSet<Id>) -> Vec<(Id, Bag<Id>)> {
        let mut stack = Vec::with_capacity(kahn.len());
        while let Some(&leaf_id) = leaves.iter().next() {
            leaves.remove(&leaf_id);
            let leaf_votes = std::mem::take(&mut kahn.get_mut(&leaf_id).unwrap().votes);
            let block = &self.blocks[&leaf_id];
            let n = leaf_votes.len();
            if n >= self.params.alpha_preference {
                stack.push((leaf_id, leaf_votes));
            }
            if self.decided(block) {
                continue;
            }
            let parent_id = block.blk.unwrap().parent;
            let parent = kahn.get_mut(&parent_id).unwrap();
            parent.in_degree -= 1;
            parent.votes.add_count(leaf_id, n);
            if parent.in_degree == 0 {
                leaves.insert(parent_id);
            }
        }
        stack
    }

    /// topological.go vote.
    fn vote(&mut self, mut vote_stack: Vec<(Id, Bag<Id>)>, decisions: &mut Vec<Decision>) -> Id {
        if vote_stack.is_empty() {
            self.blocks.get_mut(&self.last_accepted_id).unwrap().should_falter = true;
            return self.preference;
        }

        let mut new_preferred = self.last_accepted_id;
        let mut on_preferred_branch = true;
        while let Some((parent_id, votes)) = vote_stack.pop() {
            let Some(parent_block) = self.blocks.get_mut(&parent_id) else { break };

            let should_transitively_falter = parent_block.should_falter;
            let sb = parent_block.sb.as_mut().expect("a voted block has children");
            if should_transitively_falter {
                sb.record_unsuccessful_poll();
                parent_block.should_falter = false;
            }
            sb.record_poll(&votes);

            let accept = sb.finalized() && self.last_accepted_id == parent_id;
            if accept {
                self.accept_preferred_child(parent_id, decisions);
            }

            let parent_block = &self.blocks[&parent_id];
            let parent_preference = parent_block.sb.as_ref().unwrap().preference();
            let children = parent_block.children.clone();
            if accept {
                // topological.go:517: the old last accepted block leaves the tree.
                // Go keeps using its pointer below, which only reads `children`.
                self.blocks.remove(&parent_id);
            }
            if on_preferred_branch {
                new_preferred = parent_preference;
            }

            let next_id = vote_stack.last().map(|v| v.0).unwrap_or(Id::EMPTY);
            on_preferred_branch = on_preferred_branch && next_id == parent_preference;

            for child_id in children {
                if !should_transitively_falter && child_id == next_id {
                    continue;
                }
                if let Some(child) = self.blocks.get_mut(&child_id) {
                    child.should_falter = true;
                }
            }
        }
        new_preferred
    }

    /// topological.go acceptPreferredChild.
    fn accept_preferred_child(&mut self, parent_id: Id, decisions: &mut Vec<Decision>) {
        let parent = &self.blocks[&parent_id];
        let pref = parent.sb.as_ref().unwrap().preference();
        let siblings: Vec<Id> = parent.children.iter().copied().filter(|c| *c != pref).collect();
        let child = self.blocks[&pref].blk.unwrap();
        decisions.push(Decision::Accepted(pref));
        self.last_accepted_id = pref;
        self.last_accepted_height = child.height;
        self.preferred_ids.remove(&pref);
        self.preferred_heights.remove(&child.height);

        for &child_id in &siblings {
            decisions.push(Decision::Rejected(child_id));
        }
        self.reject_transitively(siblings, decisions);
    }

    /// topological.go rejectTransitively.
    fn reject_transitively(&mut self, mut rejected: Vec<Id>, decisions: &mut Vec<Decision>) {
        while let Some(id) = rejected.pop() {
            let node = self.blocks.remove(&id).unwrap();
            for child_id in node.children {
                decisions.push(Decision::Rejected(child_id));
                rejected.push(child_id);
            }
        }
    }
}
