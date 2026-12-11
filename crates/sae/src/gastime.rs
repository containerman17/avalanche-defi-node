//! The SAE gas clock: a port of avalanchego v1.15.3 `vms/saevm/proxytime`,
//! `vms/saevm/gastime`, `vms/components/gas.CalculatePrice` and the ACP-176 /
//! ACP-283 exponents of `vms/saevm/cchain/dynamic`. The base fee a block
//! executes with is `parent_clock.before_block(block_time).base_fee()`
//! (saexec/execution.go:316-325); the header's baseFeePerGas is only the
//! worst-case bound. See RULES.md section 3.

use alloy_primitives::U256;

/// proxytime.Time[gas.Gas]: whole seconds plus `fraction / hertz`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyTime {
    pub seconds: u64,
    pub fraction: u64,
    pub hertz: u64,
}

/// (a*b)/den floor, None on overflow (intmath.MulDiv).
fn mul_div(a: u64, b: u64, den: u64) -> Option<(u64, u64)> {
    let p = a as u128 * b as u128;
    let q = p / den as u128;
    if q > u64::MAX as u128 {
        return None;
    }
    Some((q as u64, (p % den as u128) as u64))
}

/// ceil((a*b)/den), None on overflow (intmath.MulDivCeil).
fn mul_div_ceil(a: u64, b: u64, den: u64) -> Option<u64> {
    let p = a as u128 * b as u128 + (den as u128 - 1);
    let q = p / den as u128;
    if q > u64::MAX as u128 {
        return None;
    }
    Some(q as u64)
}

fn bounded_add(a: u64, b: u64, ceil: u64) -> u64 {
    if b >= ceil || a >= ceil - b {
        ceil
    } else {
        a + b
    }
}

fn bounded_sub(a: u64, b: u64, floor: u64) -> u64 {
    let (min_a, overflow) = floor.overflowing_add(b);
    if overflow || a <= min_a {
        floor
    } else {
        a - b
    }
}

fn bounded_mul(a: u64, b: u64, ceil: u64) -> u64 {
    if b != 0 && a > ceil / b {
        ceil
    } else {
        a * b
    }
}

impl ProxyTime {
    /// proxytime.New: seconds, then Tick(frac).
    pub fn new(unix: u64, frac: u64, hertz: u64) -> ProxyTime {
        let mut t = ProxyTime { seconds: unix, fraction: 0, hertz };
        t.tick(frac);
        t
    }

    pub fn tick(&mut self, d: u64) {
        let sum = self.fraction as u128 + d as u128;
        self.seconds += (sum / self.hertz as u128) as u64;
        self.fraction = (sum % self.hertz as u128) as u64;
    }

    /// Returns the whole seconds and the fraction numerator (of `hertz`) moved.
    pub fn fast_forward_to(&mut self, mut to: u64, mut to_frac: u64) -> (u64, u64) {
        to += to_frac / self.hertz;
        to_frac %= self.hertz;
        let future = if to != self.seconds { to > self.seconds } else { to_frac > self.fraction };
        if !future {
            return (0, 0);
        }
        let mut sec = to - self.seconds;
        let num = if self.fraction > to_frac {
            sec -= 1;
            self.hertz - (self.fraction - to_frac)
        } else {
            to_frac - self.fraction
        };
        self.seconds = to;
        self.fraction = to_frac;
        (sec, num)
    }

    pub fn set_rate(&mut self, hertz: u64) {
        let mut frac = mul_div_ceil(self.fraction, hertz, self.hertz).expect("proxytime scale overflow");
        if frac >= hertz {
            frac -= hertz;
            self.seconds += 1;
        }
        self.fraction = frac;
        self.hertz = hertz;
    }
}

/// gas.CalculatePrice: minPrice * e^(excess/k), the EIP-4844 fake exponential.
pub fn calculate_price(min_price: u64, excess: u64, k: u64) -> u64 {
    let numerator = U256::from(excess);
    let denominator = U256::from(k);
    if denominator.is_zero() {
        // uint256 division by zero yields 0 in Go; the loop below would add
        // nothing (accum = minPrice * 0) and return 0 / 0 = 0.
        return 0;
    }
    let mut i = U256::from(1u8);
    let mut output = U256::ZERO;
    let mut accum = U256::from(min_price) * denominator;
    let max_output = denominator * U256::from(u64::MAX);
    while !accum.is_zero() {
        output += accum;
        if output >= max_output {
            return u64::MAX;
        }
        accum = accum * numerator / denominator / i;
        i += U256::from(1u8);
    }
    (output / denominator).to::<u64>()
}

/// gastime.GasPriceConfig.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriceConfig {
    pub target_to_excess_scaling: u64,
    pub min_price: u64,
    pub static_pricing: bool,
}

pub const TARGET_TO_RATE: u64 = 2;
pub const MAX_TARGET: u64 = u64::MAX / TARGET_TO_RATE;

fn clamp_target(t: u64) -> u64 {
    t.clamp(1, MAX_TARGET)
}

/// gastime.SafeRateOfTarget.
pub fn safe_rate_of_target(target: u64) -> u64 {
    clamp_target(target) * TARGET_TO_RATE
}

/// gastime.Time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasTime {
    pub t: ProxyTime,
    pub target: u64,
    pub excess: u64,
    pub config: PriceConfig,
}

fn excess_for_price(p: u64, k: u64) -> u64 {
    if p <= 1 {
        return 0;
    }
    let (mut lo, mut hi) = (1u64, u64::MAX);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if calculate_price(1, mid, k) >= p {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    if calculate_price(1, lo, k) > p {
        lo - 1
    } else {
        lo
    }
}

fn scale_excess(old_x: u64, new_t: u64, new_scale: u64, old_t: u64, old_scale: u64) -> u64 {
    let new_k = U256::from(new_t) * U256::from(new_scale);
    let old_k = U256::from(old_t) * U256::from(old_scale);
    let x = (U256::from(old_x) * new_k + old_k - U256::from(1u8)) / old_k;
    if x > U256::from(u64::MAX) {
        u64::MAX
    } else {
        x.to::<u64>()
    }
}

impl GasTime {
    /// gastime.FromProxyTime.
    pub fn from_proxy_time(t: ProxyTime, mut excess: u64, c: PriceConfig) -> anyhow::Result<GasTime> {
        anyhow::ensure!(c.target_to_excess_scaling != 0 && c.min_price != 0, "invalid gas price config {c:?}");
        if c.static_pricing {
            excess = 0;
        }
        let target = t.hertz / TARGET_TO_RATE;
        anyhow::ensure!(target != 0, "zero target");
        let mut g = GasTime { t, target, excess, config: c };
        g.enforce_min_excess();
        Ok(g)
    }

    fn k(&self) -> u64 {
        bounded_mul(self.target, self.config.target_to_excess_scaling, u64::MAX)
    }

    pub fn rate(&self) -> u64 {
        self.t.hertz
    }

    /// gastime.Time.Price (= BaseFee).
    pub fn price(&self) -> u64 {
        calculate_price(1, self.excess, self.k()).max(self.config.min_price)
    }

    pub fn tick(&mut self, g: u64) {
        self.t.tick(g);
        if self.config.static_pricing {
            return;
        }
        let (r, tg) = (self.rate(), self.target);
        let (quo, _) = mul_div(g, r - tg, r).expect("(R-T)/R < 1");
        self.excess = bounded_add(self.excess, quo, u64::MAX);
    }

    pub fn fast_forward_to(&mut self, to: u64, to_frac: u64) {
        let (sec, num) = self.t.fast_forward_to(to, to_frac);
        if sec == 0 && num == 0 {
            return;
        }
        let (r, tg) = (self.rate(), self.target);
        if self.excess / tg >= sec {
            self.excess -= sec * tg;
        } else {
            self.excess = 0;
        }
        let (quo, _) = mul_div(num, tg, r).expect("T/R < 1");
        self.excess = bounded_sub(self.excess, quo, 0);
        self.enforce_min_excess();
    }

    /// gastime.Time.BeforeBlock(time.Unix(unix, nanos)).
    pub fn before_block(&mut self, unix: u64, nanos: u64) {
        let g = mul_div_ceil(nanos, self.rate(), 1_000_000_000).expect("ns scale overflow");
        self.fast_forward_to(unix, g);
    }

    /// gastime.Time.AfterBlock.
    pub fn after_block(&mut self, used: u64, target: u64, c: PriceConfig) -> anyhow::Result<()> {
        anyhow::ensure!(c.target_to_excess_scaling != 0 && c.min_price != 0, "invalid gas price config {c:?}");
        let target = clamp_target(target);
        self.tick(used);
        self.excess = if c.static_pricing {
            0
        } else {
            scale_excess(self.excess, target, c.target_to_excess_scaling, self.target, self.config.target_to_excess_scaling)
        };
        self.target = target;
        self.t.set_rate(target * TARGET_TO_RATE);
        self.config = c;
        self.enforce_min_excess();
        Ok(())
    }

    fn enforce_min_excess(&mut self) {
        let k = self.k();
        if calculate_price(1, self.excess, k) >= self.config.min_price {
            return;
        }
        self.excess = self.excess.max(excess_for_price(self.config.min_price, k));
    }
}

/// dynamic.TargetExponent.Target (ACP-176): 1M * e^(x / 2^25).
pub fn target_of_exponent(x: u64) -> u64 {
    calculate_price(1_000_000, x, 1 << 25)
}

/// dynamic.PriceExponent.Price (ACP-283): 1 * e^(x / 415828534307635077).
pub fn price_of_exponent(x: u64) -> u64 {
    calculate_price(1, x, 415_828_534_307_635_077)
}

/// cchain hooks.GasConfigAfter(header): the target and price config a block
/// leaves the clock with, from that block's own header exponents.
pub fn gas_config_after(target_exponent: u64, min_price_exponent: u64) -> (u64, PriceConfig) {
    (
        target_of_exponent(target_exponent),
        PriceConfig { target_to_excess_scaling: 87, min_price: price_of_exponent(min_price_exponent), static_pricing: false },
    )
}

/// hook.SettledGasTime: the post-execution clock of the settled block, from the
/// settler's marker and the settled block's own header exponents.
pub fn settled_gas_time(settled_target_exp: u64, settled_price_exp: u64, gas_unix: u64, gas_numerator: u64, excess: u64) -> anyhow::Result<GasTime> {
    let (target, cfg) = gas_config_after(settled_target_exp, settled_price_exp);
    let pt = ProxyTime::new(gas_unix, gas_numerator, safe_rate_of_target(target));
    GasTime::from_proxy_time(pt, excess, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponent_zero_is_the_minimum() {
        assert_eq!(target_of_exponent(0), 1_000_000);
        assert_eq!(price_of_exponent(0), 1);
    }

    #[test]
    fn calculate_price_matches_eip4844_shape() {
        // e^1 * 1000 with k = excess: the series floors to 2718.
        assert_eq!(calculate_price(1000, 1000, 1000), 2718);
        assert_eq!(calculate_price(1, 0, 87), 1);
        assert_eq!(calculate_price(1, u64::MAX, 1), u64::MAX);
    }

    #[test]
    fn proxytime_tick_and_rate() {
        let mut t = ProxyTime::new(10, 5, 4);
        assert_eq!((t.seconds, t.fraction), (11, 1));
        t.set_rate(8);
        assert_eq!((t.seconds, t.fraction, t.hertz), (11, 2, 8));
        let (s, n) = t.fast_forward_to(13, 1);
        assert_eq!((s, n), (1, 7));
        assert_eq!(t.fast_forward_to(12, 0), (0, 0));
    }
}
