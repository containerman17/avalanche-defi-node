//! SAE commitments depend on the candidate time and the exact preferred branch.
//! Keep only the settlement window. No Firewood views or speculative reads here.
use super::Hub;
use crate::wire::{Frame, NOT_READY, RESULT};
use alloy_primitives::Bloom;
use anyhow::{ensure, Context, Result};
use exec::exec::{receipts_root, TxResult};
use follower::TxOut;
use sae::{gastime::GasTime, header::CHeader, settle::last_settled};
use std::sync::Arc;
use store::H256;

#[derive(PartialEq, Eq)]
pub(super) struct Preferred {
    pub inner: H256,
    pub outer: H256,
    pub child_p_height: u64,
}

pub(super) struct Entry {
    pub hash: H256,
    pub parent: H256,
    pub height: u64,
    pub settled: u64,
    pub root: H256,
    time_ms: u64,
    min_delay_excess: Option<u64>,
    worst_gas: u64,
    clock: GasTime,
    receipts: Arc<Vec<TxResult>>,
}

impl Entry {
    pub fn new(
        header: &CHeader,
        hash: H256,
        root: H256,
        clock: GasTime,
        receipts: Arc<Vec<TxResult>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            hash,
            parent: header.parent_hash.0,
            height: header.number,
            settled: last_settled(header),
            root,
            time_ms: header
                .time_milliseconds
                .unwrap_or_else(|| header.time.saturating_mul(1000)),
            min_delay_excess: header.min_delay_excess,
            worst_gas: header.gas_used,
            clock,
            receipts,
        })
    }

    fn finished_by(&self, ms: u64) -> bool {
        let t = self.clock.t;
        self.time_ms <= ms
            && (t.seconds < ms / 1000
                || (t.seconds == ms / 1000
                    && u128::from(t.fraction) * 1000
                        <= u128::from(ms % 1000) * u128::from(t.hertz)))
    }
}

fn before(clock: &mut GasTime, ms: u64) {
    clock.before_block(ms / 1000, (ms % 1000) * 1_000_000);
}

// AvalancheGo LastToSettleAt and worstcase.State. branch starts at parent.LastSettled().
fn commitments(f: &mut Frame, branch: &[Arc<Entry>], ms: u64) -> Result<()> {
    const TAU: u64 = 5;
    const GAS_SECONDS: u64 = TAU * 2;
    const MAX_OPEN: u64 = 2;
    const MAX_CLOSED: u64 = MAX_OPEN + 1;

    let parent = branch.last().context("missing parent")?;
    let delay = parent
        .min_delay_excess
        .map_or(1000, scheduler::min_delay_ms);
    ensure!(
        parent
            .time_ms
            .checked_add(delay)
            .is_some_and(|min| ms >= min),
        "candidate before minimum block time"
    );
    let cutoff = ms
        .checked_sub(TAU * 1000)
        .context("invalid candidate time")?;
    let index = branch
        .iter()
        .rposition(|b| b.finished_by(cutoff))
        .unwrap_or(0);
    let settled = &branch[index];
    let mut worst = settled.clock;
    let mut queued = 0u128;
    for block in &branch[index + 1..] {
        before(&mut worst, block.time_ms);
        worst.after_block(block.worst_gas, block.clock.target, block.clock.config)?;
        queued += u128::from(block.worst_gas);
    }
    before(&mut worst, ms);
    let limit = worst.rate().min(u64::MAX / (MAX_CLOSED * GAS_SECONDS)) * GAS_SECONDS;
    ensure!(
        queued <= u128::from(MAX_OPEN * limit),
        "unsettled gas queue full"
    );
    let mut actual = parent.clock;
    before(&mut actual, ms);

    let mut bloom = Bloom::ZERO;
    let receipts: Vec<_> = branch[1..=index]
        .iter()
        .flat_map(|b| b.receipts.iter())
        .collect();
    for tx in &receipts {
        bloom.accrue_bloom(tx.receipt.logs_bloom());
    }
    f.num(settled.height);
    f.bytes(&settled.root);
    f.clock(settled.clock);
    f.bytes(receipts_root(&receipts).as_slice());
    f.bytes(bloom.as_slice());
    f.num(limit);
    f.num(worst.price());
    f.num(actual.price());
    Ok(())
}

pub(super) fn request(
    hub: &Hub,
    tx: Option<&TxOut>,
    id: u64,
    outer: H256,
    ms: u64,
) -> Result<Frame> {
    let Some((selected, branch)) = hub.feed.lock().unwrap().branch(outer)? else {
        return Ok(Frame::new(NOT_READY, id));
    };
    let mut f = Frame::new(RESULT, id);
    // The receipt trie can be expensive. Never hold the consensus feed lock for it.
    commitments(&mut f, &branch, ms)?;
    f.num(selected.child_p_height);
    ensure!(
        hub.feed.lock().unwrap().still_preferred(&selected)
            && tx.is_none_or(|t| t.is_preferred(outer, selected.child_p_height)),
        "preference changed"
    );
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cutoff_includes_exact_fractions_but_never_rounds_down() {
        let mut clock = sae::gastime::settled_gas_time(0, 0, 10, 0, 0).unwrap();
        let header = CHeader {
            time_milliseconds: Some(10_499),
            ..Default::default()
        };
        clock.t.fraction = clock.t.hertz / 2;
        let entry = |c| Entry::new(&header, [0; 32], [0; 32], c, Arc::default());
        assert!(!entry(clock).finished_by(10_499));
        assert!(entry(clock).finished_by(10_500));
        clock.t.fraction += 1;
        assert!(!entry(clock).finished_by(10_500));
        assert!(entry(clock).finished_by(10_501));
    }
}
