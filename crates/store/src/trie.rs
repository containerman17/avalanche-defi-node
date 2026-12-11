//! A trie cut at a uniform depth: only the positions of levels 0..=depth are kept; below a
//! cut there are no nodes, a dirty cut is rehashed from its sorted key range.

use crate::node::{nib, Hasher, Pos};
use crate::types::*;
use std::collections::HashMap;

/// Target mean keys per cut.
pub const K: u64 = 128;
/// Re-cut a trie one level deeper when a cut holds more than this many keys.
pub const OVER: u64 = 16 * K;
/// Storage tries up to this many keys have no cut trie: their root is kept in the account.
pub const SHALLOW_MAX: u64 = 4 * K;
pub const MAX_DEPTH: u8 = 7;

pub fn level_off(l: usize) -> usize {
    ((1usize << (4 * l)) - 1) / 15
}

/// The depth d that puts n / 16^d closest to K in log scale.
pub fn depth_for(n: u64) -> u8 {
    if n <= 4 * K {
        return 0;
    }
    let d = ((n as f64 / K as f64).ln() / 16f64.ln()).round();
    d.clamp(0.0, MAX_DEPTH as f64) as u8
}

/// The deepest re-cut for n keys: the least d with 16^d >= n (at most 7).
/// Like depth_for but rounds up: cuts hold K/16..K keys instead of K/4..4K (2M accounts:
/// depth 4, 31 keys per cut; mainnet 93.5M: depth 5, the same as depth_for).
pub fn depth_ceil(n: u64) -> u8 {
    if n <= 4 * K {
        return 0;
    }
    let d = ((n as f64 / K as f64).ln() / 16f64.ln()).ceil();
    d.clamp(0.0, MAX_DEPTH as f64) as u8
}

pub fn max_depth(n: u64) -> u8 {
    let mut d = 0u8;
    while d < MAX_DEPTH && (1u64 << (4 * d)) < n {
        d += 1;
    }
    d
}

/// Key range [lo, hi) of the node at level l, index j (hi None = end of key space).
pub fn range_of(l: usize, j: u64) -> (H256, Option<H256>) {
    let mut lo = [0u8; 32];
    put_prefix(&mut lo, l, j);
    let hi = if j + 1 == 1u64 << (4 * l) {
        None
    } else {
        let mut h = [0u8; 32];
        put_prefix(&mut h, l, j + 1);
        Some(h)
    };
    (lo, hi)
}

fn put_prefix(k: &mut H256, l: usize, j: u64) {
    for i in 0..l {
        let x = ((j >> (4 * (l - 1 - i))) & 15) as u8;
        if i & 1 == 0 {
            k[i / 2] |= x << 4;
        } else {
            k[i / 2] |= x;
        }
    }
}

pub fn cut_of(k: &H256, depth: u8) -> u64 {
    let mut c = 0u64;
    for i in 0..depth as usize {
        c = c << 4 | nib(k, i) as u64;
    }
    c
}

/// Supplies sorted (key, leaf value) pairs of a key range of one trie.
pub trait Source {
    fn range(&self, lo: &H256, hi: Option<&H256>, keys: &mut Vec<H256>, vals: &mut Vec<u8>, ends: &mut Vec<usize>) -> Result<()>;
}

pub fn hash_source<S: Source + ?Sized>(src: &S, h: &mut Hasher, l: usize, j: u64) -> Result<Pos> {
    let (lo, hi) = range_of(l, j);
    let mut keys = Vec::new();
    let mut vals = Vec::new();
    let mut ends = Vec::new();
    src.range(&lo, hi.as_ref(), &mut keys, &mut vals, &mut ends)?;
    let mut vs: Vec<&[u8]> = Vec::with_capacity(keys.len());
    let mut s = 0;
    for &e in &ends {
        vs.push(&vals[s..e]);
        s = e;
    }
    Ok(h.range(&keys, &vs, l))
}

#[derive(Clone, Debug)]
pub struct CutTrie {
    pub depth: u8,
    pub pos: Vec<Pos>,
    /// RAM-only levels below recently updated cuts (one or two levels): an update rehashes only
    /// the dirty sub-cuts. Positions only (no file offsets), so a fold does not stale them.
    pub memo: HashMap<u64, Memo>,
}

/// The kept levels below one cut: `m` = 1 (16 positions at depth+1) or 2 (plus 256 at depth+2).
#[derive(Clone, Debug)]
pub struct Memo {
    pub m: u8,
    pub used: u64,
    pub pos: Vec<Pos>,
}

/// Memo levels for a cut of n keys (the Go engine's defaults: 32 and 128 keys).
pub fn memo_levels(n: u64) -> u8 {
    if n >= 128 {
        2
    } else if n >= 32 {
        1
    } else {
        0
    }
}

/// Hash of sub-range j at level l of a sorted slice (keys all under the slice's prefix).
fn slice_pos(h: &mut Hasher, keys: &[H256], vals: &[&[u8]], l: usize, j: u64) -> Pos {
    let (lo, hi) = range_of(l, j);
    let a = keys.partition_point(|k| *k < lo);
    let b = match hi {
        Some(x) => keys.partition_point(|k| *k < x),
        None => keys.len(),
    };
    h.range(&keys[a..b], &vals[a..b], l)
}

/// Cut c at depth d recomputed whole from its range; fills a memo of m levels.
fn cut_full<S: Source + ?Sized>(src: &S, h: &mut Hasher, d: usize, c: u64) -> Result<(Pos, Option<Memo>)> {
    let (lo, hi) = range_of(d, c);
    let (mut keys, mut vals, mut ends) = (Vec::new(), Vec::new(), Vec::new());
    src.range(&lo, hi.as_ref(), &mut keys, &mut vals, &mut ends)?;
    let mut vs: Vec<&[u8]> = Vec::with_capacity(keys.len());
    let mut s = 0;
    for &e in &ends {
        vs.push(&vals[s..e]);
        s = e;
    }
    let m = memo_levels(keys.len() as u64);
    if m == 0 {
        return Ok((h.range(&keys, &vs, d), None));
    }
    let mut pos = vec![Pos::EMPTY; if m == 2 { 16 + 256 } else { 16 }];
    if m == 2 {
        for x in 0..256u64 {
            pos[16 + x as usize] = slice_pos(h, &keys, &vs, d + 2, c << 8 | x);
        }
    }
    for i in 0..16u64 {
        pos[i as usize] = if m == 2 {
            let kids: &[Pos; 16] = pos[16 + 16 * i as usize..32 + 16 * i as usize].try_into().unwrap();
            let kids = *kids;
            match h.combine(&kids, d + 1) {
                Some(p) => p,
                None => slice_pos(h, &keys, &vs, d + 1, c << 4 | i),
            }
        } else {
            slice_pos(h, &keys, &vs, d + 1, c << 4 | i)
        };
    }
    let kids: [Pos; 16] = pos[..16].try_into().unwrap();
    let p = match h.combine(&kids, d) {
        Some(p) => p,
        None => h.range(&keys, &vs, d),
    };
    Ok((p, Some(Memo { m, used: 0, pos })))
}

/// Cut c updated through its memo: only the sub-cuts in mask (bit = the two nibbles below d).
fn cut_memo<S: Source + ?Sized>(src: &S, h: &mut Hasher, d: usize, c: u64, mask: &[u64; 4], mo: &mut Memo) -> Result<Pos> {
    let bit = |x: usize| mask[x >> 6] >> (x & 63) & 1 != 0;
    for i in 0..16usize {
        if !(0..16).any(|y| bit(i << 4 | y)) {
            continue;
        }
        if mo.m == 2 {
            for y in 0..16usize {
                if bit(i << 4 | y) {
                    mo.pos[16 + (i << 4 | y)] = hash_source(src, h, d + 2, c << 8 | (i << 4 | y) as u64)?;
                }
            }
            let kids: [Pos; 16] = mo.pos[16 + 16 * i..32 + 16 * i].try_into().unwrap();
            mo.pos[i] = match h.combine(&kids, d + 1) {
                Some(p) => p,
                None => hash_source(src, h, d + 1, c << 4 | i as u64)?,
            };
        } else {
            mo.pos[i] = hash_source(src, h, d + 1, c << 4 | i as u64)?;
        }
    }
    let kids: [Pos; 16] = mo.pos[..16].try_into().unwrap();
    Ok(match h.combine(&kids, d) {
        Some(p) => p,
        None => hash_source(src, h, d, c)?,
    })
}

impl CutTrie {
    pub fn cuts(&self) -> u64 {
        1u64 << (4 * self.depth as u64)
    }
    pub fn root_pos(&self) -> &Pos {
        &self.pos[0]
    }
    pub fn root(&self) -> H256 {
        self.pos[0].root_hash()
    }
    pub fn count(&self) -> u64 {
        self.pos[0].count
    }

    /// Builds every position from the source.
    pub fn build<S: Source + Sync + ?Sized>(src: &S, depth: u8, h: &mut Hasher) -> Result<CutTrie> {
        let mut t = CutTrie { depth, pos: vec![Pos::EMPTY; level_off(depth as usize + 1)], memo: HashMap::new() };
        let d = depth as usize;
        let base = level_off(d);
        if d >= 2 {
            use rayon::prelude::*;
            let ps: Vec<Result<Pos>> = (0..t.cuts()).into_par_iter().map_init(Hasher::default, |h, c| hash_source(src, h, d, c)).collect();
            for (c, p) in ps.into_iter().enumerate() {
                t.pos[base + c] = p?;
            }
        } else {
            for c in 0..t.cuts() {
                t.pos[base + c as usize] = hash_source(src, h, d, c)?;
            }
        }
        for l in (0..d).rev() {
            for j in 0..(1u64 << (4 * l)) {
                t.node(src, h, l, j)?;
            }
        }
        Ok(t)
    }

    /// Builds from a pre-sorted complete list (import path).
    pub fn build_from(keys: &[H256], vals: &[&[u8]], depth: u8, h: &mut Hasher) -> CutTrie {
        struct Slice<'a>(&'a [H256], &'a [&'a [u8]]);
        impl Source for Slice<'_> {
            fn range(&self, lo: &H256, hi: Option<&H256>, keys: &mut Vec<H256>, vals: &mut Vec<u8>, ends: &mut Vec<usize>) -> Result<()> {
                let a = self.0.partition_point(|k| k < lo);
                let b = match hi {
                    Some(h) => self.0.partition_point(|k| k < h),
                    None => self.0.len(),
                };
                for i in a..b {
                    keys.push(self.0[i]);
                    vals.extend_from_slice(self.1[i]);
                    ends.push(vals.len());
                }
                Ok(())
            }
        }
        CutTrie::build(&Slice(keys, vals), depth, h).expect("slice source cannot fail")
    }

    fn node<S: Source + Sync + ?Sized>(&mut self, src: &S, h: &mut Hasher, l: usize, j: u64) -> Result<()> {
        node_in(self, src, h, l, j)
    }

    /// Rehashes the given dirty cuts (sorted, unique) and their ancestors. Returns the largest
    /// cut key count seen.
    pub fn update<S: Source + Sync + ?Sized>(&mut self, src: &S, h: &mut Hasher, cuts: &mut Vec<u64>) -> Result<u64> {
        use rayon::prelude::*;
        let d = self.depth as usize;
        let mut most = 0;
        for c in cuts.iter() {
            self.memo.remove(c);
        }
        if cuts.len() >= 8 {
            let ps: Vec<Result<Pos>> = cuts
                .par_iter()
                .map_init(Hasher::default, |h, &c| hash_source(src, h, d, c))
                .collect();
            for (&c, p) in cuts.iter().zip(ps) {
                let p = p?;
                most = most.max(p.count);
                self.pos[level_off(d) + c as usize] = p;
            }
        } else {
            for &c in cuts.iter() {
                let p = hash_source(src, h, d, c)?;
                most = most.max(p.count);
                self.pos[level_off(d) + c as usize] = p;
            }
        }
        for l in (0..d).rev() {
            cuts.iter_mut().for_each(|c| *c >>= 4);
            cuts.dedup();
            for &j in cuts.iter() {
                self.node(src, h, l, j)?;
            }
        }
        Ok(most)
    }

    /// Updates the cuts that hold `keys` (the dirty keys of a block), through the memos.
    /// Returns the largest updated cut's key count. `now` stamps the memos for `sweep`.
    pub fn update_keys<S: Source + Sync + ?Sized>(&mut self, src: &S, h: &mut Hasher, keys: &[H256], now: u64) -> Result<u64> {
        update_keys_in(self, src, h, keys, now)
    }

    /// Drops the memos last used before `oldest` (bounds the memo RAM to recently hot cuts).
    pub fn sweep(&mut self, oldest: u64) {
        self.memo.retain(|_, m| m.used >= oldest);
    }

    pub fn largest_cut(&self) -> u64 {
        let d = self.depth as usize;
        self.pos[level_off(d)..].iter().map(|p| p.count).max().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::keccak256;

    #[test]
    fn cut_trie_matches_full_hash() {
        for &n in &[0usize, 1, 2, 17, 300, 2000, 5000] {
            let mut keys: Vec<H256> = (0..n as u64).map(|i| keccak256(&i.to_le_bytes())).collect();
            keys.sort();
            let vals: Vec<Vec<u8>> = (0..n).map(|i| vec![(i % 100 + 1) as u8]).collect();
            let vs: Vec<&[u8]> = vals.iter().map(|v| &v[..]).collect();
            let want = crate::node::root_of(&keys, &vs);
            for d in 0..=3u8 {
                let t = CutTrie::build_from(&keys, &vs, d, &mut Hasher::default());
                assert_eq!(t.root(), want, "n {n} d {d}");
                assert_eq!(t.count(), n as u64);
            }
        }
    }

    #[test]
    fn ranges() {
        let (lo, hi) = range_of(1, 3);
        assert_eq!(lo[0], 0x30);
        assert_eq!(hi.unwrap()[0], 0x40);
        assert!(range_of(1, 15).1.is_none());
        assert_eq!(range_of(0, 0).1, None);
        assert_eq!(depth_for(512), 0);
        assert_eq!(depth_for(93_500_000), 5);
        assert_eq!(max_depth(300), 3);
    }
}

/// The positions and memos a trie update reads and writes: the trie itself, or a delta
/// over a trie that stays unchanged (a speculative layer, `crate::spec`).
pub trait Cells {
    fn depth(&self) -> u8;
    fn get(&self, i: usize) -> Pos;
    fn set(&mut self, i: usize, p: Pos);
    /// The memo of cut c, taken out for an update (a delta clones the trie's).
    fn take_memo(&mut self, c: u64) -> Option<Memo>;
    /// The memo of cut c after an update (None: the cut keeps no memo now).
    fn put_memo(&mut self, c: u64, m: Option<Memo>);
}

impl Cells for CutTrie {
    fn depth(&self) -> u8 {
        self.depth
    }
    fn get(&self, i: usize) -> Pos {
        self.pos[i]
    }
    fn set(&mut self, i: usize, p: Pos) {
        self.pos[i] = p;
    }
    fn take_memo(&mut self, c: u64) -> Option<Memo> {
        self.memo.remove(&c)
    }
    fn put_memo(&mut self, c: u64, m: Option<Memo>) {
        if let Some(m) = m {
            self.memo.insert(c, m);
        }
    }
}

/// Changed positions and memos over an unchanged trie (None memo: the cut lost its memo).
#[derive(Clone, Debug, Default)]
pub struct Delta {
    pub pos: HashMap<usize, Pos>,
    pub memo: HashMap<u64, Option<Memo>>,
}

/// A trie read through a delta; all writes go to the delta.
pub struct Over<'a> {
    pub t: &'a CutTrie,
    pub d: &'a mut Delta,
}

impl Over<'_> {
    pub fn root_pos(&self) -> Pos {
        self.get(0)
    }
}

impl Cells for Over<'_> {
    fn depth(&self) -> u8 {
        self.t.depth
    }
    fn get(&self, i: usize) -> Pos {
        self.d.pos.get(&i).copied().unwrap_or(self.t.pos[i])
    }
    fn set(&mut self, i: usize, p: Pos) {
        self.d.pos.insert(i, p);
    }
    fn take_memo(&mut self, c: u64) -> Option<Memo> {
        match self.d.memo.remove(&c) {
            Some(m) => m,
            None => self.t.memo.get(&c).cloned(),
        }
    }
    fn put_memo(&mut self, c: u64, m: Option<Memo>) {
        self.d.memo.insert(c, m);
    }
}

fn node_in<C: Cells + ?Sized, S: Source + Sync + ?Sized>(t: &mut C, src: &S, h: &mut Hasher, l: usize, j: u64) -> Result<()> {
    let mut kids = [Pos::EMPTY; 16];
    let b = level_off(l + 1) + 16 * j as usize;
    for (i, k) in kids.iter_mut().enumerate() {
        *k = t.get(b + i);
    }
    let p = match h.combine(&kids, l) {
        Some(p) => p,
        None => hash_source(src, h, l, j)?,
    };
    t.set(level_off(l) + j as usize, p);
    Ok(())
}

/// `CutTrie::update_keys` over any `Cells` (the same code for the store's own trie and
/// for a speculative delta, so both give the same positions).
pub fn update_keys_in<C: Cells + ?Sized, S: Source + Sync + ?Sized>(t: &mut C, src: &S, h: &mut Hasher, keys: &[H256], now: u64) -> Result<u64> {
    use rayon::prelude::*;
    let d = t.depth() as usize;
    let mut groups: HashMap<u64, [u64; 4]> = HashMap::new();
    for k in keys {
        let x = (nib(k, d) as usize) << 4 | nib(k, d + 1) as usize;
        groups.entry(cut_of(k, d as u8)).or_insert([0; 4])[x >> 6] |= 1 << (x & 63);
    }
    let mut work: Vec<(u64, [u64; 4], Option<Memo>)> = groups.into_iter().map(|(c, m)| (c, m, t.take_memo(c))).collect();
    let one = |h: &mut Hasher, (c, mask, mo): &mut (u64, [u64; 4], Option<Memo>)| -> Result<Pos> {
        if let Some(m) = mo.as_mut() {
            let p = cut_memo(src, h, d, *c, mask, m)?;
            if memo_levels(p.count) <= m.m {
                return Ok(p);
            }
            // the cut grew past its kept levels: refill deeper
        }
        let (p, m) = cut_full(src, h, d, *c)?;
        *mo = m;
        Ok(p)
    };
    // leaves the cuts will rehash: a memo hit about a sub-cut per dirty key, a miss the cut
    let est: u64 = work.iter().map(|(c, m, mo)| if mo.is_some() { 8 * m.iter().map(|x| x.count_ones() as u64).sum::<u64>() } else { t.get(level_off(d) + *c as usize).count }).sum();
    let par = if crate::knob::on("seqsmall") { work.len() >= 2 && est >= 1024 } else { work.len() >= 4 };
    let ps: Vec<Result<Pos>> = if par {
        work.par_iter_mut().map_init(Hasher::default, |h, w| one(h, w)).collect()
    } else {
        work.iter_mut().map(|w| one(h, w)).collect()
    };
    let mut most = 0;
    let mut cuts = Vec::with_capacity(work.len());
    for ((c, _, mo), p) in work.into_iter().zip(ps) {
        let p = p?;
        most = most.max(p.count);
        t.set(level_off(d) + c as usize, p);
        t.put_memo(c, mo.map(|mut m| {
            m.used = now;
            m
        }));
        cuts.push(c);
    }
    cuts.sort_unstable();
    for l in (0..d).rev() {
        cuts.iter_mut().for_each(|c| *c >>= 4);
        cuts.dedup();
        for &j in cuts.iter() {
            node_in(t, src, h, l, j)?;
        }
    }
    Ok(most)
}
