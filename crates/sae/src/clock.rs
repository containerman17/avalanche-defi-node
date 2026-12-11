//! Driving the gas clock across a range of blocks: seeded from the settlement
//! marker of the block before the range, stepped per block as saexec does
//! (BeforeBlock(block time) -> base fee; AfterBlock(gas consumed, the block's
//! own target and price config)), and checked against every later marker.

use crate::gastime::{gas_config_after, settled_gas_time, GasTime};
use crate::header::CHeader;
use anyhow::{bail, ensure, Result};
use std::collections::BTreeMap;

/// The clock after block `s`, from the first header in `headers` whose marker
/// names `s` (hook.SettledGasTime).
pub fn seed(headers: &BTreeMap<u64, CHeader>, s: u64) -> Result<GasTime> {
    let settled = headers.get(&s).ok_or_else(|| anyhow::anyhow!("no header {s}"))?;
    let settler = headers.values().find(|h| h.settled().height == s && !h.settled().is_synchronous());
    let Some(settler) = settler else { bail!("no header in the set settles {s}") };
    let m = settler.settled();
    settled_gas_time(settled.target_exponent.unwrap_or(0), settled.min_price_exponent.unwrap_or(0), m.gas_unix, m.gas_numerator, m.excess)
}

/// The smallest height >= `from` that some header settles (so the clock can
/// be seeded right before height+1).
pub fn first_seedable(headers: &BTreeMap<u64, CHeader>, from: u64) -> Option<u64> {
    headers.values().map(|h| h.settled().height).filter(|s| *s >= from && headers.contains_key(s)).min()
}

pub struct Step {
    pub base_fee: u64,
    pub after: GasTime,
}

/// One block: the base fee it executes with and the clock after it.
pub fn step(parent: &GasTime, h: &CHeader, gas_consumed: u64) -> Result<Step> {
    ensure!(!h.settled().is_synchronous(), "block {} is synchronous (pre-SAE)", h.number);
    let mut c = *parent;
    let (unix, nanos) = h.block_time();
    c.before_block(unix, nanos);
    let base_fee = c.price();
    if let Some(bound) = h.base_fee {
        // CheckBaseFeeBound: the header carries the worst-case bound.
        ensure!(alloy_primitives::U256::from(base_fee) <= bound, "block {}: base fee {base_fee} above the worst-case bound {bound}", h.number);
    }
    let (target, cfg) = gas_config_after(h.target_exponent.unwrap_or(0), h.min_price_exponent.unwrap_or(0));
    c.after_block(gas_consumed, target, cfg)?;
    Ok(Step { base_fee, after: c })
}

/// Checks the clock after block `s` against a header's marker naming `s`.
pub fn check_marker(after: &GasTime, settler: &CHeader) -> Result<()> {
    let m = settler.settled();
    if (after.t.seconds, after.t.fraction, after.excess) != (m.gas_unix, m.gas_numerator, m.excess) {
        bail!(
            "clock after {} differs from the marker in {}: ours (unix {}, numerator {}, excess {}, rate {}) marker (unix {}, numerator {}, excess {})",
            m.height, settler.number, after.t.seconds, after.t.fraction, after.excess, after.t.hertz, m.gas_unix, m.gas_numerator, m.excess
        );
    }
    Ok(())
}
