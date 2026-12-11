//! Validator sampling as `snow/validators/set.go` sample (v1.15.3:
//! `sampler.NewDeterministicWeightedWithoutReplacement` with a time-seeded
//! source): `k` distinct stake units drawn uniformly from [0, total weight),
//! each mapped to the validator that owns it (cumulative weights). One
//! validator can appear several times.

use std::collections::HashSet;

/// splitmix64; seeded from the clock like Go's sampler source.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9e37_79b9_7f4a_7c15)
    }
    pub fn from_time() -> Rng {
        Rng::new(avanet::now_ns())
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// uniform in [0, n), n > 0 (rejection, no modulo bias)
    pub fn below(&mut self, n: u64) -> u64 {
        let zone = u64::MAX - (u64::MAX % n);
        loop {
            let v = self.next_u64();
            if v < zone {
                return v % n;
            }
        }
    }
}

/// `k` stake-weighted draws without replacement of stake units over
/// `weights` (validator, weight). None when the total weight is below k
/// (errInsufficientWeight).
pub fn sample<T: Copy>(rng: &mut Rng, weights: &[(T, u64)], k: usize) -> Option<Vec<T>> {
    let total: u64 = weights.iter().map(|w| w.1).sum();
    if (total as u128) < k as u128 {
        return None;
    }
    let mut cum = Vec::with_capacity(weights.len());
    let mut acc = 0u64;
    for w in weights {
        acc += w.1;
        cum.push(acc);
    }
    let mut seen = HashSet::with_capacity(k);
    let mut out = Vec::with_capacity(k);
    while out.len() < k {
        let u = rng.below(total);
        if !seen.insert(u) {
            continue;
        }
        // the first validator whose cumulative weight is above u
        let i = cum.partition_point(|c| *c <= u);
        out.push(weights[i].0);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_follow_stake() {
        let w = [(0u8, 1u64), (1, 3), (2, 0), (3, 6)];
        let mut r = Rng::new(1);
        let mut n = [0u32; 4];
        for _ in 0..20_000 {
            for x in sample(&mut r, &w, 1).unwrap() {
                n[x as usize] += 1;
            }
        }
        assert_eq!(n[2], 0);
        assert!((1700..2300).contains(&n[0]), "{n:?}");
        assert!((5500..6500).contains(&n[1]), "{n:?}");
        // without replacement of units: k = total gives every unit once
        let all = sample(&mut r, &w, 10).unwrap();
        assert_eq!(all.iter().filter(|x| **x == 3).count(), 6);
        assert!(sample(&mut r, &w, 11).is_none());
    }
}
