//! Merkle Patricia node encoding and hashing of sorted key ranges.
//!
//! A `Pos` is the node at a trie path of `l` nibbles, as its parent branch would
//! reference it: a 32-byte hash, or the inline encoding when shorter than 32 bytes.

use crate::keccak::keccak256;
use crate::rlp::{put_bytes, put_header, wrap_list};
use crate::types::{H256, EMPTY_ROOT};

pub const K_EMPTY: u8 = 0;
pub const K_BRANCH: u8 = 1;
/// a leaf or an extension: its path grows by a nibble when it moves up a level
pub const K_OTHER: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pos {
    pub r: [u8; 32],
    /// 0 = empty, < 32 = inline encoding length, 32 = hash
    pub n: u8,
    pub kind: u8,
    /// keys below this position
    pub count: u64,
}

impl Default for Pos {
    fn default() -> Self {
        Pos::EMPTY
    }
}

impl Pos {
    pub const EMPTY: Pos = Pos { r: [0; 32], n: 0, kind: K_EMPTY, count: 0 };

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn rref(&self) -> &[u8] {
        &self.r[..self.n as usize]
    }

    /// The root hash when this is the root position.
    pub fn root_hash(&self) -> H256 {
        match self.n {
            0 => EMPTY_ROOT,
            32 => self.r,
            _ => keccak256(self.rref()),
        }
    }

    fn of(enc: &[u8], kind: u8, count: u64) -> Pos {
        let mut p = Pos { r: [0; 32], n: 0, kind, count };
        if enc.len() < 32 {
            p.r[..enc.len()].copy_from_slice(enc);
            p.n = enc.len() as u8;
        } else {
            p.r = keccak256(enc);
            p.n = 32;
        }
        p
    }

    /// Appends this position as a child item of a branch or extension.
    fn put_child(&self, out: &mut Vec<u8>) {
        match self.n {
            0 => out.push(0x80),
            32 => {
                out.push(0xa0);
                out.extend_from_slice(&self.r);
            }
            _ => out.extend_from_slice(self.rref()),
        }
    }
}

#[inline]
pub fn nib(k: &H256, i: usize) -> u8 {
    let b = k[i >> 1];
    if i & 1 == 0 {
        b >> 4
    } else {
        b & 0x0f
    }
}

/// Appends the hex-prefix encoding of nibbles [from, to) of k as an RLP string.
fn put_hp(out: &mut Vec<u8>, k: &H256, from: usize, to: usize, leaf: bool) {
    let n = to - from;
    let mut buf = [0u8; 33];
    let flag = if leaf { 2u8 } else { 0 };
    let mut j;
    let mut i = from;
    if n % 2 == 1 {
        buf[0] = ((flag | 1) << 4) | nib(k, i);
        i += 1;
    } else {
        buf[0] = flag << 4;
    }
    j = 1;
    while i < to {
        buf[j] = (nib(k, i) << 4) | nib(k, i + 1);
        i += 2;
        j += 1;
    }
    put_bytes(out, &buf[..j]);
}

/// Number of equal nibbles of a and b, starting at nibble `from`.
fn common(a: &H256, b: &H256, from: usize) -> usize {
    let mut i = from;
    while i < 64 && nib(a, i) == nib(b, i) {
        i += 1;
    }
    i
}

const LEAF: u8 = 0;
const EXT: u8 = 1;
const BR: u8 = 2;
const NONE: u32 = u32::MAX;

/// One node of a range's trie before hashing: kids index Lay::nodes; h = height (leaves 0).
struct LNode {
    kind: u8,
    h: u8,
    from: u8,
    to: u8,
    key: u32,
    count: u64,
    kids: [u32; 16],
}

#[derive(Default)]
struct Lay {
    nodes: Vec<LNode>,
}

impl Lay {
    fn push(&mut self, n: LNode) -> u32 {
        self.nodes.push(n);
        (self.nodes.len() - 1) as u32
    }
    fn build(&mut self, keys: &[H256], i: usize, j: usize, l: usize) -> u32 {
        if j - i == 1 {
            return self.push(LNode { kind: LEAF, h: 0, from: l as u8, to: 64, key: i as u32, count: 1, kids: [NONE; 16] });
        }
        let cp = common(&keys[i], &keys[j - 1], l);
        if cp > l {
            let c = self.branch(keys, i, j, cp);
            let h = self.nodes[c as usize].h + 1;
            let mut kids = [NONE; 16];
            kids[0] = c;
            return self.push(LNode { kind: EXT, h, from: l as u8, to: cp as u8, key: i as u32, count: (j - i) as u64, kids });
        }
        self.branch(keys, i, j, l)
    }
    fn branch(&mut self, keys: &[H256], i: usize, j: usize, l: usize) -> u32 {
        let mut kids = [NONE; 16];
        let mut h = 0;
        let mut a = i;
        while a < j {
            let x = nib(&keys[a], l);
            let mut b = a + 1;
            while b < j && nib(&keys[b], l) == x {
                b += 1;
            }
            let c = self.build(keys, a, b, l + 1);
            h = h.max(self.nodes[c as usize].h + 1);
            kids[x as usize] = c;
            a = b;
        }
        self.push(LNode { kind: BR, h, from: l as u8, to: l as u8, key: i as u32, count: (j - i) as u64, kids })
    }
}

/// Scratch buffers for hashing.
#[derive(Default)]
pub struct Hasher {
    bufs: Vec<Vec<u8>>,
    arena: Vec<u8>,
}

impl Hasher {
    fn buf(&mut self, depth: usize) -> Vec<u8> {
        let mut b = if depth < self.bufs.len() { std::mem::take(&mut self.bufs[depth]) } else { Vec::with_capacity(600) };
        b.clear();
        b
    }
    fn put(&mut self, depth: usize, b: Vec<u8>) {
        while self.bufs.len() <= depth {
            self.bufs.push(Vec::new());
        }
        self.bufs[depth] = b;
    }

    /// The node at nibble depth `l` over sorted unique keys (sharing their first l nibbles) with
    /// their leaf values (the RLP item each leaf stores).
    pub fn range(&mut self, keys: &[H256], vals: &[&[u8]], l: usize) -> Pos {
        debug_assert_eq!(keys.len(), vals.len());
        self.range_with(keys, vals, l, crate::knob::on("simd"))
    }

    /// range, with the leaves hashed in SIMD lanes first when `lanes` (and AVX2 is there).
    pub fn range_with(&mut self, keys: &[H256], vals: &[&[u8]], l: usize, lanes: bool) -> Pos {
        if lanes && keys.len() >= 8 && crate::simd::available() {
            return self.range_lanes(keys, vals, l);
        }
        self.rec(keys, vals, l)
    }

    /// range with every node hashed in SIMD lanes: the node tree is laid out first, then nodes
    /// are encoded and hashed one height at a time (leaves first), each height in one batch.
    fn range_lanes(&mut self, keys: &[H256], vals: &[&[u8]], l: usize) -> Pos {
        let mut t = Lay::default();
        let root = t.build(keys, 0, keys.len(), l);
        let maxh = t.nodes.iter().map(|n| n.h).max().unwrap_or(0);
        let mut pos = vec![Pos::EMPTY; t.nodes.len()];
        let mut by_h: Vec<Vec<u32>> = vec![Vec::new(); maxh as usize + 1];
        for (i, n) in t.nodes.iter().enumerate() {
            by_h[n.h as usize].push(i as u32);
        }
        let mut enc = std::mem::take(&mut self.arena);
        for ids in &by_h {
            enc.clear();
            let mut ends = Vec::with_capacity(ids.len());
            for &i in ids {
                let n = &t.nodes[i as usize];
                let s = enc.len();
                match n.kind {
                    LEAF => {
                        put_hp(&mut enc, &keys[n.key as usize], n.from as usize, 64, true);
                        put_bytes(&mut enc, vals[n.key as usize]);
                    }
                    EXT => {
                        put_hp(&mut enc, &keys[n.key as usize], n.from as usize, n.to as usize, false);
                        pos[n.kids[0] as usize].put_child(&mut enc);
                    }
                    _ => {
                        for &k in &n.kids {
                            if k == NONE {
                                enc.push(0x80);
                            } else {
                                pos[k as usize].put_child(&mut enc);
                            }
                        }
                        enc.push(0x80);
                    }
                }
                wrap_list(&mut enc, s);
                ends.push(enc.len());
            }
            let mut big: Vec<&[u8]> = Vec::new();
            let mut at: Vec<u32> = Vec::new();
            let mut s = 0;
            for (j, &i) in ids.iter().enumerate() {
                let n = &t.nodes[i as usize];
                let kind = if n.kind == BR { K_BRANCH } else { K_OTHER };
                let e = &enc[s..ends[j]];
                if e.len() < 32 {
                    pos[i as usize] = Pos::of(e, kind, n.count);
                } else {
                    pos[i as usize] = Pos { r: [0; 32], n: 32, kind, count: n.count };
                    big.push(e);
                    at.push(i);
                }
                s = ends[j];
            }
            let mut hs = vec![[0u8; 32]; big.len()];
            crate::simd::hash_batch(&big, &mut hs);
            for (j, &i) in at.iter().enumerate() {
                pos[i as usize].r = hs[j];
            }
        }
        self.arena = enc;
        pos[root as usize]
    }

    fn rec(&mut self, keys: &[H256], vals: &[&[u8]], l: usize) -> Pos {
        match keys.len() {
            0 => Pos::EMPTY,
                        1 => {
                let mut b = self.buf(l);
                put_hp(&mut b, &keys[0], l, 64, true);
                put_bytes(&mut b, vals[0]);
                wrap_list(&mut b, 0);
                let p = Pos::of(&b, K_OTHER, 1);
                self.put(l, b);
                p
            }
            n => {
                let cp = common(&keys[0], &keys[n - 1], l);
                if cp > l {
                    let child = self.branch(keys, vals, cp);
                    let mut b = self.buf(l);
                    put_hp(&mut b, &keys[0], l, cp, false);
                    child.put_child(&mut b);
                    wrap_list(&mut b, 0);
                    let p = Pos::of(&b, K_OTHER, n as u64);
                    self.put(l, b);
                    p
                } else {
                    self.branch(keys, vals, l)
                }
            }
        }
    }

    fn branch(&mut self, keys: &[H256], vals: &[&[u8]], l: usize) -> Pos {
        let mut kids = [Pos::EMPTY; 16];
        let mut i = 0;
        while i < keys.len() {
            let x = nib(&keys[i], l);
            let mut j = i + 1;
            while j < keys.len() && nib(&keys[j], l) == x {
                j += 1;
            }
            kids[x as usize] = self.rec(&keys[i..j], &vals[i..j], l + 1);
            i = j;
        }
        self.branch_of(&kids, l, keys.len() as u64)
    }

    fn branch_of(&mut self, kids: &[Pos; 16], l: usize, count: u64) -> Pos {
        let mut b = self.buf(l);
        for k in kids {
            k.put_child(&mut b);
        }
        b.push(0x80);
        wrap_list(&mut b, 0);
        let p = Pos::of(&b, K_BRANCH, count);
        self.put(l, b);
        p
    }

    /// The position at depth l over its 16 children at depth l+1; None when exactly one
    /// child is a leaf or an extension (its path grows: the caller hashes the key range).
    pub fn combine(&mut self, kids: &[Pos; 16], l: usize) -> Option<Pos> {
        let mut m = 0;
        let mut one = 0;
        let mut count = 0;
        for (i, k) in kids.iter().enumerate() {
            if !k.is_empty() {
                m += 1;
                one = i;
                count += k.count;
            }
        }
        match m {
            0 => Some(Pos::EMPTY),
            1 if kids[one].kind == K_BRANCH => {
                let mut b = self.buf(l);
                // one-nibble extension path
                let hp = [0x10u8 | one as u8];
                put_bytes(&mut b, &hp);
                kids[one].put_child(&mut b);
                wrap_list(&mut b, 0);
                let p = Pos::of(&b, K_OTHER, count);
                self.put(l, b);
                Some(p)
            }
            1 => None,
            _ => Some(self.branch_of(kids, l, count)),
        }
    }
}

/// The root of a whole trie over sorted unique keys.
pub fn root_of(keys: &[H256], vals: &[&[u8]]) -> H256 {
    Hasher::default().range(keys, vals, 0).root_hash()
}

#[allow(dead_code)]
fn _unused(out: &mut Vec<u8>) {
    put_header(out, false, 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::hex32;

    #[test]
    fn lanes_equal_scalar() {
        for n in [8usize, 9, 50, 300, 2000] {
            for l in [0usize, 1] {
                let mut keys: Vec<H256> = (0..n as u64).map(|i| keccak256(&i.to_le_bytes())).collect();
                if l == 1 {
                    keys.iter_mut().for_each(|k| k[0] = (k[0] & 0x0f) | 0x50);
                }
                keys.sort();
                let vals: Vec<Vec<u8>> = (0..n).map(|i| vec![0x42; 1 + i % 40]).collect();
                let vs: Vec<&[u8]> = vals.iter().map(|v| &v[..]).collect();
                let a = Hasher::default().range_with(&keys, &vs, l, false);
                let b = Hasher::default().range_with(&keys, &vs, l, true);
                assert_eq!(a, b, "n {n} l {l}");
            }
        }
    }

    #[test]
    fn empty_and_single() {
        assert_eq!(root_of(&[], &[]), EMPTY_ROOT);
        // a one-account trie checked against go-ethereum in the oracle tests; here only
        // determinism and that a branch differs from a leaf
        let k1 = hex32("1000000000000000000000000000000000000000000000000000000000000000");
        let k2 = hex32("2000000000000000000000000000000000000000000000000000000000000000");
        let r1 = root_of(&[k1], &[b"\x01"]);
        let r2 = root_of(&[k1, k2], &[b"\x01", b"\x02"]);
        assert_ne!(r1, r2);
    }
}
