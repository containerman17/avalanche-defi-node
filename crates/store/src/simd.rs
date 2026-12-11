//! Batched Keccak-256: four messages per AVX2 lane set (the idea of keccaksimd's 4-lane
//! kernel). Messages with the same number of 136-byte blocks share lanes; the rest, and CPUs
//! without AVX2, use the scalar keccak.

use crate::keccak::keccak256;
use crate::types::H256;

const RATE: usize = 136;

pub fn available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// out[i] = keccak256(msgs[i]).
pub fn hash_batch(msgs: &[&[u8]], out: &mut [H256]) {
    assert_eq!(msgs.len(), out.len());
    #[cfg(target_arch = "x86_64")]
    if msgs.len() >= 4 && available() {
        // group by padded block count
        let mut idx: Vec<u32> = (0..msgs.len() as u32).collect();
        idx.sort_unstable_by_key(|&i| msgs[i as usize].len() / RATE);
        let mut i = 0;
        while i < idx.len() {
            let nb = msgs[idx[i] as usize].len() / RATE;
            let mut j = i;
            while j < idx.len() && msgs[idx[j] as usize].len() / RATE == nb {
                j += 1;
            }
            let mut g = i;
            while g + 4 <= j {
                let ids = [idx[g] as usize, idx[g + 1] as usize, idx[g + 2] as usize, idx[g + 3] as usize];
                let m = [msgs[ids[0]], msgs[ids[1]], msgs[ids[2]], msgs[ids[3]]];
                let h = unsafe { x4::hash4(&m, nb + 1) };
                for l in 0..4 {
                    out[ids[l]] = h[l];
                }
                g += 4;
            }
            for k in g..j {
                out[idx[k] as usize] = keccak256(msgs[idx[k] as usize]);
            }
            i = j;
        }
        return;
    }
    for (o, m) in out.iter_mut().zip(msgs) {
        *o = keccak256(m);
    }
}

#[cfg(target_arch = "x86_64")]
mod x4 {
    use super::RATE;
    use std::arch::x86_64::*;

    const RC: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
        0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
        0x000000000000800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];

    macro_rules! rol {
        ($x:expr, 0) => {
            $x
        };
        ($x:expr, $n:literal) => {
            _mm256_or_si256(_mm256_slli_epi64::<$n>($x), _mm256_srli_epi64::<{ 64 - $n }>($x))
        };
    }

    #[target_feature(enable = "avx2")]
    unsafe fn permute(a: &mut [__m256i; 25]) {
        for &rc in RC.iter() {
            // theta
            let c0 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[0], a[5]), _mm256_xor_si256(a[10], a[15])), a[20]);
            let c1 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[1], a[6]), _mm256_xor_si256(a[11], a[16])), a[21]);
            let c2 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[2], a[7]), _mm256_xor_si256(a[12], a[17])), a[22]);
            let c3 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[3], a[8]), _mm256_xor_si256(a[13], a[18])), a[23]);
            let c4 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(a[4], a[9]), _mm256_xor_si256(a[14], a[19])), a[24]);
            let d = [
                _mm256_xor_si256(c4, rol!(c1, 1)),
                _mm256_xor_si256(c0, rol!(c2, 1)),
                _mm256_xor_si256(c1, rol!(c3, 1)),
                _mm256_xor_si256(c2, rol!(c4, 1)),
                _mm256_xor_si256(c3, rol!(c0, 1)),
            ];
            for y in 0..5 {
                for x in 0..5 {
                    a[x + 5 * y] = _mm256_xor_si256(a[x + 5 * y], d[x]);
                }
            }
            // rho + pi: b[y, 2x+3y] = rol(a[x, y], r[x, y])
            let b = [
                a[0],
                rol!(a[6], 44),
                rol!(a[12], 43),
                rol!(a[18], 21),
                rol!(a[24], 14),
                rol!(a[3], 28),
                rol!(a[9], 20),
                rol!(a[10], 3),
                rol!(a[16], 45),
                rol!(a[22], 61),
                rol!(a[1], 1),
                rol!(a[7], 6),
                rol!(a[13], 25),
                rol!(a[19], 8),
                rol!(a[20], 18),
                rol!(a[4], 27),
                rol!(a[5], 36),
                rol!(a[11], 10),
                rol!(a[17], 15),
                rol!(a[23], 56),
                rol!(a[2], 62),
                rol!(a[8], 55),
                rol!(a[14], 39),
                rol!(a[15], 41),
                rol!(a[21], 2),
            ];
            // chi
            for y in 0..5 {
                let r = 5 * y;
                a[r] = _mm256_xor_si256(b[r], _mm256_andnot_si256(b[r + 1], b[r + 2]));
                a[r + 1] = _mm256_xor_si256(b[r + 1], _mm256_andnot_si256(b[r + 2], b[r + 3]));
                a[r + 2] = _mm256_xor_si256(b[r + 2], _mm256_andnot_si256(b[r + 3], b[r + 4]));
                a[r + 3] = _mm256_xor_si256(b[r + 3], _mm256_andnot_si256(b[r + 4], b[r]));
                a[r + 4] = _mm256_xor_si256(b[r + 4], _mm256_andnot_si256(b[r], b[r + 1]));
            }
            // iota
            a[0] = _mm256_xor_si256(a[0], _mm256_set1_epi64x(rc as i64));
        }
    }

    /// Hashes 4 messages that all pad to `blocks` blocks of 136 bytes.
    #[target_feature(enable = "avx2")]
    pub unsafe fn hash4(m: &[&[u8]; 4], blocks: usize) -> [[u8; 32]; 4] {
        let mut a = [_mm256_setzero_si256(); 25];
        let mut last = [[0u8; RATE]; 4];
        for l in 0..4 {
            let full = (blocks - 1) * RATE;
            let tail = &m[l][full..];
            last[l][..tail.len()].copy_from_slice(tail);
            last[l][tail.len()] ^= 0x01;
            last[l][RATE - 1] ^= 0x80;
        }
        for blk in 0..blocks {
            let src: [&[u8]; 4] = if blk + 1 == blocks {
                [&last[0], &last[1], &last[2], &last[3]]
            } else {
                let o = blk * RATE;
                [&m[0][o..o + RATE], &m[1][o..o + RATE], &m[2][o..o + RATE], &m[3][o..o + RATE]]
            };
            for w in 0..RATE / 8 {
                let rd = |s: &[u8]| i64::from_le_bytes(s[8 * w..8 * w + 8].try_into().unwrap());
                let v = _mm256_set_epi64x(rd(src[3]), rd(src[2]), rd(src[1]), rd(src[0]));
                a[w] = _mm256_xor_si256(a[w], v);
            }
            permute(&mut a);
        }
        let mut out = [[0u8; 32]; 4];
        for w in 0..4 {
            let mut t = [0u64; 4];
            _mm256_storeu_si256(t.as_mut_ptr() as *mut __m256i, a[w]);
            for l in 0..4 {
                out[l][8 * w..8 * w + 8].copy_from_slice(&t[l].to_le_bytes());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_matches_scalar() {
        let mut msgs: Vec<Vec<u8>> = Vec::new();
        let mut x = 7u64;
        for n in [0usize, 1, 31, 32, 64, 100, 135, 136, 137, 271, 272, 300, 532, 600] {
            for _ in 0..5 {
                let v: Vec<u8> = (0..n)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x as u8
                    })
                    .collect();
                msgs.push(v);
            }
        }
        let refs: Vec<&[u8]> = msgs.iter().map(|m| &m[..]).collect();
        let mut out = vec![[0u8; 32]; refs.len()];
        hash_batch(&refs, &mut out);
        for (m, o) in refs.iter().zip(&out) {
            assert_eq!(*o, keccak256(m), "len {}", m.len());
        }
        assert!(available(), "test box has no AVX2: the lane path was not tested");
    }
}
