use crate::pvm;
use avanet::Id;
use pchain::{NodeId, PChain, ValidatorSet};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockInfo {
    pub height: u64,
    pub hash: [u8; 32],
    pub parent: [u8; 32],
    pub id: [u8; 32],
    pub parent_id: [u8; 32],
    pub time_ms: u64,
    pub backfill: bool,
}

#[derive(Clone)]
pub struct ArchiveMeta {
    pub raw: Arc<Vec<u8>>,
    pub parent_p_height: u64,
    pub parent_time_s: u64,
    pub validators: Option<Arc<ValidatorSet>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forecast {
    pub head: BlockInfo,
    pub parent_time_s: u64,
    pub parent_p_height: u64,
    pub parent_epoch: Option<(u64, u64, i64)>,
    pub p_height: u64,
    pub child_p_height: u64,
    pub slots: Vec<ForecastSlot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForecastSlot {
    pub height: u64,
    pub time_ms: u64,
    pub slot: u64,
    pub proposer: [u8; 20],
}

/// Synchronous on the consensus thread. Queue work before returning.
pub trait Observer: Send + Sync {
    fn seen(&self, _b: BlockInfo) {}
    fn executing(&self, _b: BlockInfo) {}
    fn accepting(&self, _b: BlockInfo) {}
    fn verified(&self, _b: BlockInfo, _valid: bool) {}
    fn preference(&self, _b: BlockInfo) {}
    fn wants_archive(&self) -> bool {
        false
    }
    fn archive(&self, _b: BlockInfo, _meta: ArchiveMeta) {}
    fn schedule(&self, _s: Forecast) {}
    fn unavailable(&self) {}
}

// PlatformVM GetMinimumHeight uses local acceptance times, including during catch-up.
#[derive(Default)]
pub(crate) struct RecentP(VecDeque<(Instant, u64)>);

impl RecentP {
    pub fn accepted(&mut self, now: Instant, height: u64) {
        self.0.push_back((now, height));
        if self.0.len() > 64 { self.0.pop_front(); }
    }

    pub fn child_height(&mut self, now: Instant, tip: u64, parent: u64) -> u64 {
        while self.0.front().is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(30)) {
            self.0.pop_front();
        }
        let minimum = self.0.front().map_or(tip, |(_, h)| h.saturating_sub(1));
        parent.max(minimum)
    }
}

#[derive(Clone)]
pub(crate) struct Target {
    pub head: BlockInfo,
    pub parent_s: u64,
    pub child_p_height: u64,
    pub delay_ms: u64,
    pub validators: Arc<ValidatorSet>,
}

impl Target {
    pub fn next(&self, chain: Id, now_ms: u64) -> Option<ForecastSlot> {
        let height = self.head.height.checked_add(1)?;
        let time_ms = now_ms.max(self.head.time_ms.checked_add(self.delay_ms)?);
        let slot = pvm::slot(self.parent_s, time_ms / 1000);
        let proposer = self.validators.proposer(chain.0, height, slot)?.0;
        Some(ForecastSlot { height, time_ms, slot, proposer })
    }

    // Only the next block's parent is known. Project subsequent parents at
    // the recommended child P height and freeze the last voted minimum delay.
    pub fn forecast(&self, chain: Id, now_ms: u64, current: &ValidatorSet) -> Vec<ForecastSlot> {
        let mut slots = Vec::new();
        let end = now_ms.saturating_add(30_000);
        let Some(mut next) = self.next(chain, now_ms) else { return slots };
        while next.time_ms < end {
            let parent_s = next.time_ms / 1000;
            let height = next.height.saturating_add(1);
            let time_ms = next.time_ms.saturating_add(self.delay_ms.max(1));
            slots.push(next);
            if time_ms >= end {
                break;
            }
            let slot = pvm::slot(parent_s, time_ms / 1000);
            let Some(proposer) = current.proposer(chain.0, height, slot) else { break };
            next = ForecastSlot { height, time_ms, slot, proposer: proposer.0 };
        }
        slots
    }
}

// P bootstraps before C. Keep just the weight changes past the P window,
// expanding one set at a time as backfill runs in ascending order.
pub(crate) struct BootstrapWeights {
    from: u64,
    through: u64,
    current: Arc<ValidatorSet>,
    last: Arc<ValidatorSet>,
    changes: VecDeque<(u64, NodeId, u64)>,
}

impl BootstrapWeights {
    pub fn from_seed(pc: &PChain, seed: pchain::SeedHistory) -> Option<Self> {
        let through = pc.height();
        let mut w = Self {
            from: seed.from,
            through,
            current: Arc::new(ValidatorSet::new(&BTreeMap::new())),
            last: pc.validators(through)?,
            changes: seed.changes,
        };
        w.at(seed.from)?;
        Some(w)
    }

    pub fn new(pc: &PChain) -> Option<Self> {
        let from = pc.oldest_height();
        let current = pc.validators(from)?;
        let mut w = Self { from, through: from, last: current.clone(), current, changes: VecDeque::new() };
        for h in from..=pc.height() {
            w.capture(h, pc.validators(h)?);
        }
        Some(w)
    }

    pub fn capture(&mut self, h: u64, set: Arc<ValidatorSet>) {
        self.through = h;
        if Arc::ptr_eq(&self.last, &set) {
            return;
        }
        for &(id, weight) in &set.validators {
            if self.last.weight(&id) != weight {
                self.changes.push_back((h, id, weight));
            }
        }
        for &(id, _) in &self.last.validators {
            if set.weight(&id) == 0 {
                self.changes.push_back((h, id, 0));
            }
        }
        self.last = set;
    }

    pub fn at(&mut self, h: u64) -> Option<Arc<ValidatorSet>> {
        if !(self.from..=self.through).contains(&h) {
            return None;
        }
        self.from = h;
        if self.changes.front().is_some_and(|x| x.0 <= h) {
            let mut weights: BTreeMap<_, _> = self.current.validators.iter().copied().collect();
            while self.changes.front().is_some_and(|x| x.0 <= h) {
                let (_, id, weight) = self.changes.pop_front().unwrap();
                if weight == 0 {
                    weights.remove(&id);
                } else {
                    weights.insert(id, weight);
                }
            }
            self.current = Arc::new(ValidatorSet::new(&weights));
        }
        Some(self.current.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validators(id: u8) -> Arc<ValidatorSet> {
        Arc::new(ValidatorSet::new(&BTreeMap::from([(NodeId([id; 20]), 123)])))
    }

    #[test]
    fn builder_height_obeys_parent_and_local_acceptance_window() {
        let mut recent = RecentP::default();
        let start = Instant::now();
        assert_eq!(recent.child_height(start, 10, 8), 10);
        for height in 11..=75 { recent.accepted(start, height); }
        let boundary = start + Duration::from_secs(30);
        assert_eq!(recent.child_height(boundary, 75, 8), 11);
        assert_eq!(recent.child_height(boundary, 75, 60), 60);
        assert_eq!(recent.child_height(boundary + Duration::from_nanos(1), 75, 60), 75);
    }

    #[test]
    fn forecast_first_slot_matches_submission_across_a_missed_turn() {
        let chain = Id([2; 32]);
        let head = BlockInfo { height: 22, time_ms: 100_123, backfill: false, hash: [3; 32], parent: [4; 32], id: [5; 32], parent_id: [6; 32] };
        let target = Target { head, parent_s: 100, child_p_height: 50, delay_ms: 700, validators: validators(7) };
        let current = validators(8);
        assert_eq!(target.next(chain, 100_200).unwrap().time_ms, 100_823);
        let slots = target.forecast(chain, 106_000, &current);
        assert_eq!(slots.first(), target.next(chain, 106_000).as_ref());
        assert_eq!(slots[0], ForecastSlot { height: 23, time_ms: 106_000, slot: 1, proposer: [7; 20] });
        assert_eq!(slots[1], ForecastSlot { height: 24, time_ms: 106_700, slot: 0, proposer: [8; 20] });
        assert!((135_300..136_000).contains(&slots.last().unwrap().time_ms));
    }

    #[test]
    fn backfill_expands_only_recorded_weight_changes_in_order() {
        let first = validators(1);
        let second = Arc::new(ValidatorSet::new(&BTreeMap::from([(NodeId([1; 20]), 4), (NodeId([2; 20]), 7)])));
        let last = validators(3);
        let mut history = BootstrapWeights { from: 10, through: 10, current: first.clone(), last: first.clone(), changes: VecDeque::new() };
        history.capture(12, second.clone());
        history.capture(24, last.clone());
        assert!(history.at(9).is_none());
        assert!(history.at(25).is_none());
        assert_eq!(history.at(11).unwrap(), first);
        assert_eq!(history.at(12).unwrap(), second);
        let repeated = history.at(13).unwrap();
        assert!(Arc::ptr_eq(&repeated, &history.at(23).unwrap()));
        assert_eq!(history.at(24).unwrap(), last);
    }
}
