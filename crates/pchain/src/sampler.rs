//! Post-Durango expected proposer: port of `vms/proposervm/proposer/windower.go`
//! (ExpectedProposer), `utils/sampler` (deterministic weighted sampling
//! without replacement: uniformReplacer + weightedHeap) and gonum's
//! `prng.MT19937_64` (v0.17.0), bit for bit.

const NN: usize = 312;
const MM: usize = 156;
const MATRIX_A: u64 = 0xB5026F5AA96619E9;
const UPPER: u64 = 0xFFFFFFFF80000000;
const LOWER: u64 = 0x7FFFFFFF;

pub struct Mt19937_64 {
    mt: [u64; NN],
    mti: usize,
}

impl Mt19937_64 {
    pub fn new(seed: u64) -> Self {
        let mut mt = [0u64; NN];
        mt[0] = seed;
        for i in 1..NN {
            mt[i] = 6364136223846793005u64.wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 62)).wrapping_add(i as u64);
        }
        Mt19937_64 { mt, mti: NN }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mag01 = [0u64, MATRIX_A];
        if self.mti >= NN {
            let mt = &mut self.mt;
            for i in 0..NN - MM {
                let x = (mt[i] & UPPER) | (mt[i + 1] & LOWER);
                mt[i] = mt[i + MM] ^ (x >> 1) ^ mag01[(x & 1) as usize];
            }
            for i in NN - MM..NN - 1 {
                let x = (mt[i] & UPPER) | (mt[i + 1] & LOWER);
                mt[i] = mt[i + MM - NN] ^ (x >> 1) ^ mag01[(x & 1) as usize];
            }
            let x = (mt[NN - 1] & UPPER) | (mt[0] & LOWER);
            mt[NN - 1] = mt[MM - 1] ^ (x >> 1) ^ mag01[(x & 1) as usize];
            self.mti = 0;
        }
        let mut x = self.mt[self.mti];
        self.mti += 1;
        x ^= (x >> 29) & 0x5555555555555555;
        x ^= (x << 17) & 0x71D67FFFEDA60000;
        x ^= (x << 37) & 0xFFF7EEE000000000;
        x ^= x >> 43;
        x
    }

    /// `sampler.rng.Uint64Inclusive`.
    pub fn uint64_inclusive(&mut self, n: u64) -> u64 {
        if n & n.wrapping_add(1) == 0 {
            self.next_u64() & n
        } else if n > i64::MAX as u64 {
            loop {
                let v = self.next_u64();
                if v <= n {
                    return v;
                }
            }
        } else {
            let max = (1u64 << 63) - 1 - (1u64 << 63) % (n + 1);
            loop {
                let v = self.next_u64() & i64::MAX as u64;
                if v <= max {
                    return v % (n + 1);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct HeapElem {
    weight: u64,
    cumulative: u64,
    index: usize,
}

/// `sampler.weightedHeap` over the weights in validator order.
#[derive(Clone, Debug, Default)]
pub struct WeightedHeap(Vec<HeapElem>);

impl WeightedHeap {
    pub fn new(weights: &[u64]) -> Self {
        let mut h: Vec<HeapElem> =
            weights.iter().enumerate().map(|(i, &w)| HeapElem { weight: w, cumulative: w, index: i }).collect();
        // Heavier first, then lower index (a total order, so stable or not
        // does not matter).
        h.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.index.cmp(&b.index)));
        for i in (1..h.len()).rev() {
            let p = (i - 1) >> 1;
            h[p].cumulative = h[p].cumulative.checked_add(h[i].cumulative).expect("total weight overflows u64");
        }
        WeightedHeap(h)
    }

    pub fn sample(&self, mut value: u64) -> Option<usize> {
        let h = &self.0;
        if h.is_empty() || h[0].cumulative <= value {
            return None;
        }
        let mut i = 0;
        loop {
            let e = h[i];
            if value < e.weight {
                return Some(e.index);
            }
            value -= e.weight;
            i = i * 2 + 1;
            if h[i].cumulative <= value {
                value -= h[i].cumulative;
                i += 1;
            }
        }
    }
}

/// Index of the expected proposer (windower.expectedProposer with one sample).
pub fn expected_index(heap: &WeightedHeap, total: u64, chain_source: u64, c_height: u64, slot: u64) -> Option<usize> {
    if total == 0 {
        return None;
    }
    let mut src = Mt19937_64::new(chain_source ^ c_height ^ slot.reverse_bits());
    // uniformReplacer.Next with no earlier draws: Uint64Inclusive(total-1).
    let draw = src.uint64_inclusive(total - 1);
    heap.sample(draw)
}
