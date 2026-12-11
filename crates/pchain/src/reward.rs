//! Port of `vms/platformvm/reward/calculator.go` (v1.15.3): the primary
//! network potential reward, with the Helicon ramp of the minimum
//! consumption rate, and `reward.Split`.

pub const PERCENT_DENOMINATOR: u64 = 1_000_000;
const NS: u128 = 1_000_000_000;

/// Reward parameters (the same on Fuji and mainnet: `genesis/genesis_*.go`).
#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub max_consumption_rate: u64,
    pub min_consumption_rate: u64,
    pub minting_period_ns: u128,
    pub supply_cap: u64,
    /// Unix seconds of the Helicon activation (`upgrade/upgrade.go`).
    pub helicon_time: u64,
}

impl Config {
    pub const fn new(helicon_time: u64) -> Config {
        Config {
            max_consumption_rate: 120_000,
            min_consumption_rate: 100_000,
            minting_period_ns: 365 * 24 * 3600 * NS,
            supply_cap: 720_000_000 * 1_000_000_000,
            helicon_time,
        }
    }
}

/// Little-endian u32 limbs, just enough for the calculator.
#[derive(Clone)]
struct Big(Vec<u32>);

impl Big {
    fn from(v: u128) -> Big {
        let mut b = Big((0..4).map(|i| (v >> (32 * i)) as u32).collect());
        b.trim();
        b
    }
    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }
    fn mul(&self, o: &Big) -> Big {
        let mut r = vec![0u32; self.0.len() + o.0.len() + 1];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry: u64 = 0;
            for (j, &b) in o.0.iter().enumerate() {
                let t = a as u64 * b as u64 + r[i + j] as u64 + carry;
                r[i + j] = t as u32;
                carry = t >> 32;
            }
            let mut k = i + o.0.len();
            while carry > 0 {
                let t = r[k] as u64 + carry;
                r[k] = t as u32;
                carry = t >> 32;
                k += 1;
            }
        }
        let mut b = Big(r);
        b.trim();
        b
    }
    /// Floor division by d (0 < d < 2^96).
    fn div(&self, d: u128) -> Big {
        assert!(d > 0 && d < 1 << 96);
        let mut q = vec![0u32; self.0.len()];
        let mut rem: u128 = 0;
        for i in (0..self.0.len()).rev() {
            let cur = (rem << 32) | self.0[i] as u128;
            q[i] = (cur / d) as u32;
            rem = cur % d;
        }
        let mut b = Big(q);
        b.trim();
        b
    }
    fn to_u64(&self) -> Option<u64> {
        match self.0.len() {
            0 => Some(0),
            1 => Some(self.0[0] as u64),
            2 => Some(self.0[0] as u64 | (self.0[1] as u64) << 32),
            _ => None,
        }
    }
}

/// `reward.calculator.Calculate`; `staked_ns` is the duration in ns.
fn calculate(c: &Config, min_rate: u64, staked_ns: u128, amount: u64, supply: u64) -> u64 {
    let num = (c.max_consumption_rate - min_rate) as u128 * staked_ns + min_rate as u128 * c.minting_period_ns;
    let den = c.minting_period_ns * PERCENT_DENOMINATOR as u128;
    // Go computes supplyCap - currentSupply in uint64 arithmetic.
    let remaining = c.supply_cap.wrapping_sub(supply);
    let r = Big::from(remaining as u128)
        .mul(&Big::from(num))
        .mul(&Big::from(amount as u128))
        .mul(&Big::from(staked_ns))
        .div(den)
        .div(supply as u128)
        .div(c.minting_period_ns);
    match r.to_u64() {
        Some(v) => v.min(remaining),
        None => remaining,
    }
}

/// `reward.primaryNetworkCalculator.Calculate`: start in unix seconds,
/// duration in seconds.
pub fn primary(c: &Config, start: u64, duration_s: u64, amount: u64, supply: u64) -> u64 {
    const TARGET: u64 = 75_000;
    const RAMP_NS: u128 = 90 * 24 * 3600 * NS;
    let mut min_rate = c.min_consumption_rate;
    if start >= c.helicon_time && min_rate != TARGET && c.max_consumption_rate >= TARGET {
        let full = min_rate.abs_diff(TARGET) as u128;
        let elapsed_ns = (start - c.helicon_time) as u128 * NS;
        let change = if elapsed_ns < RAMP_NS { (full * elapsed_ns / RAMP_NS) as u64 } else { full as u64 };
        if min_rate < TARGET {
            min_rate += change;
        } else {
            min_rate -= change;
        }
    }
    calculate(c, min_rate, duration_s as u128 * NS, amount, supply)
}

/// `reward.Split`: (amount from shares, remainder).
pub fn split(total: u64, shares: u32) -> (u64, u64) {
    let rem_shares = PERCENT_DENOMINATOR - shares as u64;
    let rem = match rem_shares.checked_mul(total) {
        Some(v) => v / PERCENT_DENOMINATOR,
        None => rem_shares * (total / PERCENT_DENOMINATOR),
    };
    (total - rem, rem)
}
