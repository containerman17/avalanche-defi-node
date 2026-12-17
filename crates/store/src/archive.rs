//! Archive mode: old values in the log records, a side index per sealed log section, and
//! the lookup "value of a key at block N".
//!
//! Old values (the `olds` part of a v2 log record, see `wal`), one entry per account write
//! of the block, in order:
//! ```text
//! tag u8: 0 account fields not written | 1 old account absent | 2 old account present
//!         (then nonce u64 | balance 32 | code_hash 32 | multicoin u8)
//! n u32, n x (slot 32 | old value 32): the storage a wipe or delete dropped (nonzero slots)
//! old value 32 per slot write (none for a delete, whose slots are not applied)
//! ```
//! The old value of a slot written after a wipe in the same block is 0 (the wiped storage);
//! the value before the block is then the wipe entry's. A reader takes the FIRST entry of a
//! key in a record: that is the value before the block.
//!
//! Side index `log-<first>.idx` next to `log-<first>.wal` (the sealed log is never touched):
//! ```text
//! header 64: magic "DNIDX001" | first u64 | n_blocks u64 | n_keys u64 | n_post u64 |
//!            bloom_words u64 | log_len u64 | bloom_k u32 | 0 u32
//! block table: n_blocks x u64 (record offset in the log)
//! bloom: bloom_words x u64 (10 bits per key, k = 7, over the changed keys)
//! key table: n_keys x 72 (acct 32 | slot 32 | post_start u32 | kind u8 (0 account,
//!            1 slot) | 0 0 0), sorted by (acct, kind, slot)
//! postings: n_post x u16 (block - first), ascending per key
//! crc32c u32 of everything before it
//! ```

use std::collections::HashMap;
use crate::base::Base;
use crate::frontier::Reader;
use crate::overlay::{AcctState, Overlay};
use crate::types::*;
use crate::wal;
use crate::writes::{AccountWrite, AcctChange, BlockWrites};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// No log section may hold more blocks (block numbers inside a section are 16 bits).
pub const MAX_SECTION: u64 = 65535;
/// Archive mode cuts a section that reaches this many blocks (at the next epoch end).
pub const SECTION_GUARD: u64 = 65000;

const IMAGIC: &[u8; 8] = b"DNIDX001";
const IHDR: usize = 64;
const ROW: usize = 72;
const BLOOM_K: u32 = 7;

// ---- old values: writing (store, block thread) ----

/// The old account entry of one write (from the live overlay when it is there).
pub(crate) fn put_acct_old(out: &mut Vec<u8>, a: &AccountWrite, live: &Overlay, frozen: Option<&Overlay>, base: &Reader) -> Result<()> {
    if a.change == AcctChange::None {
        out.push(0);
        return Ok(());
    }
    let old = match live.accts.get(&a.key).map(|e| e.state) {
        Some(AcctState::Set(x)) => Some(x),
        Some(AcctState::Deleted) => None,
        _ => below_acct(frozen, base, &a.key)?,
    };
    put_account(out, old);
    Ok(())
}

pub(crate) fn put_account(out: &mut Vec<u8>, old: Option<Account>) {
    match old {
        None => out.push(1),
        Some(x) => {
            out.push(2);
            out.extend_from_slice(&x.nonce.to_le_bytes());
            out.extend_from_slice(&x.balance);
            out.extend_from_slice(&x.code_hash);
            out.push(x.multicoin as u8);
        }
    }
}

pub(crate) fn put_wiped(out: &mut Vec<u8>, gone: &[(H256, H256)]) {
    out.extend_from_slice(&(gone.len() as u32).to_le_bytes());
    for (k, v) in gone {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
}

fn below_acct(frozen: Option<&Overlay>, base: &Reader, k: &H256) -> Result<Option<Account>> {
    if let Some(e) = frozen.and_then(|o| o.accts.get(k)) {
        match e.state {
            AcctState::Set(x) => return Ok(Some(x)),
            AcctState::Deleted => return Ok(None),
            AcctState::Untouched => {}
        }
    }
    Ok(base.account(k)?.map(|r| r.acct))
}

pub(crate) fn below_slot(frozen: Option<&Overlay>, base: &Reader, a: &H256, s: &H256) -> Result<H256> {
    if let Some(e) = frozen.and_then(|o| o.accts.get(a)) {
        if let Some(v) = e.slots.get(s) {
            return Ok(*v);
        }
        if e.wiped {
            return Ok([0; 32]);
        }
    }
    Ok(base.slot(a, s)?.unwrap_or([0; 32]))
}

// ---- old values: reading ----

/// A key of the state: an account (by keccak(address)) or a slot (keccak(address),
/// keccak(slot)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    Acct(H256),
    Slot(H256, H256),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    Acct(Option<Account>),
    /// zero = empty
    Slot(H256),
}

impl Key {
    fn parts(&self) -> (H256, u8, H256) {
        match self {
            Key::Acct(a) => (*a, 0, [0; 32]),
            Key::Slot(a, s) => (*a, 1, *s),
        }
    }
}

/// Calls `f(key, old value)` for every old-value entry of a record, in record order.
pub fn walk_olds(w: &BlockWrites, olds: &[u8], mut f: impl FnMut(Key, Value) -> bool) -> Result<()> {
    let mut p = 0usize;
    let mut take = |n: usize| -> Result<&[u8]> {
        if p + n > olds.len() {
            return corrupt("olds: truncated");
        }
        p += n;
        Ok(&olds[p - n..p])
    };
    let h = |b: &[u8]| -> H256 { b.try_into().unwrap() };
    for a in &w.accounts {
        match take(1)?[0] {
            0 => {}
            1 => {
                if !f(Key::Acct(a.key), Value::Acct(None)) {
                    return Ok(());
                }
            }
            2 => {
                let b = take(73)?;
                let x = Account { nonce: u64::from_le_bytes(b[..8].try_into().unwrap()), balance: h(&b[8..40]), code_hash: h(&b[40..72]), multicoin: b[72] != 0 };
                if !f(Key::Acct(a.key), Value::Acct(Some(x))) {
                    return Ok(());
                }
            }
            _ => return corrupt("olds: account tag"),
        }
        let n = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
        for _ in 0..n {
            let b = take(64)?;
            if !f(Key::Slot(a.key, h(&b[..32])), Value::Slot(h(&b[32..]))) {
                return Ok(());
            }
        }
        if a.change != AcctChange::Delete {
            for (k, _) in &a.slots {
                let b = take(32)?;
                if !f(Key::Slot(a.key, *k), Value::Slot(h(b))) {
                    return Ok(());
                }
            }
        }
    }
    if p != olds.len() {
        return corrupt("olds: trailing bytes");
    }
    Ok(())
}

/// The value of `key` after block `w` (forward reads): None when the record does not change it.
/// The merge rule of the store: a delete or a storage wipe clears the slots, then the
/// block's slot writes apply (none after a delete).
pub fn fwd_value(w: &BlockWrites, key: &Key) -> Result<Option<Value>> {
    let mut out = None;
    for a in &w.accounts {
        match key {
            Key::Acct(k) if *k == a.key => match a.change {
                AcctChange::Set(x) => out = Some(Value::Acct(Some(x))),
                AcctChange::Delete => out = Some(Value::Acct(None)),
                AcctChange::None => {}
            },
            Key::Slot(k, sl) if *k == a.key => {
                if a.change == AcctChange::Delete || a.wipe_storage {
                    out = Some(Value::Slot([0; 32]));
                }
                if a.change != AcctChange::Delete {
                    for (s2, v) in &a.slots {
                        if s2 == sl {
                            out = Some(Value::Slot(*v));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// The value of `key` before block `w`: the first entry of the key in its olds (a slot
/// absent from a wipe's list but written after the wipe was 0, and its entry says 0).
pub fn old_value(w: &BlockWrites, olds: &[u8], key: &Key) -> Result<Option<Value>> {
    let mut out = None;
    walk_olds(w, olds, |k, v| {
        if k == *key {
            out = Some(v);
            return false;
        }
        true
    })?;
    Ok(out)
}

// ---- side index ----

fn bloom_hash(a: &H256, kind: u8, s: &H256) -> (u64, u64) {
    let u = |b: &[u8]| u64::from_le_bytes(b[..8].try_into().unwrap());
    if kind == 0 {
        (u(&a[..8]), u(&a[8..16]) | 1)
    } else {
        (u(&a[..8]) ^ u(&s[..8]).rotate_left(21) ^ 0x9e37_79b9_7f4a_7c15, (u(&a[8..16]) ^ u(&s[8..16]).rotate_left(43)) | 1)
    }
}

/// Builds a section's index by one pass over its log file. `last`: the open section (a
/// torn tail ends it); a sealed section must be whole. Every record must be v2.
pub fn build_index(log: &Path, last: bool) -> Result<Vec<u8>> {
    let first = seg_first(log)?;
    let b = std::fs::read(log)?;
    let mut offs: Vec<u64> = Vec::new();
    let mut ents: Vec<(H256, u8, H256, u16)> = Vec::new();
    let mut p = 0usize;
    while p < b.len() {
        let Some(r) = wal::raw_at(&b, p) else {
            if last {
                break;
            }
            return corrupt(format!("index {}: bad record at {p} in a sealed section", log.display()));
        };
        let j = offs.len() as u64;
        let Some((olds, _)) = r.v2 else {
            return corrupt(format!("index {}: block {} has a v1 record (old format, written without archive mode: no history here)", log.display(), first + j));
        };
        let (w, used) = BlockWrites::decode(r.writes)?;
        if used != r.writes.len() || w.height != first + j {
            return corrupt(format!("index {}: record {j} is block {}, not {}", log.display(), w.height, first + j));
        }
        if j >= MAX_SECTION {
            return corrupt(format!("index {}: over {MAX_SECTION} blocks", log.display()));
        }
        walk_olds(&w, olds, |k, _| {
            let (a, kind, s) = k.parts();
            ents.push((a, kind, s, j as u16));
            true
        })?;
        offs.push(p as u64);
        p += r.size;
    }
    ents.sort_unstable();
    ents.dedup();
    let mut rows: Vec<(H256, u8, H256, u32)> = Vec::new();
    let mut post: Vec<u16> = Vec::with_capacity(ents.len());
    for (a, kind, s, j) in &ents {
        if rows.last().map_or(true, |r| (r.0, r.1, r.2) != (*a, *kind, *s)) {
            rows.push((*a, *kind, *s, post.len() as u32));
        }
        post.push(*j);
    }
    let words = ((rows.len() as u64 * 10).div_ceil(64)).max(1).next_power_of_two();
    let mut bloom = vec![0u64; words as usize];
    let mask = words * 64 - 1;
    for (a, kind, s, _) in &rows {
        let (h1, h2) = bloom_hash(a, *kind, s);
        for i in 0..BLOOM_K as u64 {
            let bit = h1.wrapping_add(i.wrapping_mul(h2)) & mask;
            bloom[(bit / 64) as usize] |= 1 << (bit % 64);
        }
    }
    let mut out = Vec::with_capacity(IHDR + offs.len() * 8 + bloom.len() * 8 + rows.len() * ROW + post.len() * 2 + 4);
    out.extend_from_slice(IMAGIC);
    for x in [first, offs.len() as u64, rows.len() as u64, post.len() as u64, words, p as u64] {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.extend_from_slice(&BLOOM_K.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for o in &offs {
        out.extend_from_slice(&o.to_le_bytes());
    }
    for x in &bloom {
        out.extend_from_slice(&x.to_le_bytes());
    }
    for (a, kind, s, st) in &rows {
        out.extend_from_slice(a);
        out.extend_from_slice(s);
        out.extend_from_slice(&st.to_le_bytes());
        out.extend_from_slice(&[*kind, 0, 0, 0]);
    }
    for j in &post {
        out.extend_from_slice(&j.to_le_bytes());
    }
    let c = crc32c::crc32c(&out);
    out.extend_from_slice(&c.to_le_bytes());
    Ok(out)
}

pub fn index_path(log: &Path) -> PathBuf {
    log.with_extension("idx")
}

fn seg_first(log: &Path) -> Result<u64> {
    log.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("log-"))
        .and_then(|n| n.strip_suffix(".wal"))
        .and_then(|x| x.parse().ok())
        .ok_or_else(|| Error::Invalid(format!("{}: not a log segment name", log.display())))
}

/// The section's index file exists with a sane header for this log (header and sizes; the
/// crc is checked when a lookup reads it).
pub fn index_sane(log: &Path) -> bool {
    let (Ok(m), Ok(f)) = (std::fs::metadata(log), std::fs::File::open(index_path(log))) else { return false };
    let mut h = [0u8; IHDR];
    let Ok(len) = f.metadata().map(|x| x.len()) else { return false };
    f.read_exact_at(&mut h, 0).is_ok() && Hdr::parse(&h).is_some_and(|x| x.file_len() == len && x.log_len == m.len() && x.first == seg_first(log).unwrap_or(u64::MAX))
}

/// A sealed section's index exists with a sane header for this log (`index_sane`); else it
/// is deleted and built again.
pub fn ensure_index(log: &Path) -> Result<()> {
    let ip = index_path(log);
    if index_sane(log) {
        return Ok(());
    }
    if ip.exists() {
        eprintln!("ARCHIVE INDEX {}: broken, deleted and built again", ip.display());
        std::fs::remove_file(&ip)?;
    }
    let b = build_index(log, false)?;
    let tmp = ip.with_extension("idx.tmp");
    std::fs::write(&tmp, &b)?;
    std::fs::File::open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, &ip)?;
    wal::sync_dir(ip.parent().unwrap_or(Path::new(".")))
}

/// Copies `src` into `dir` under the same name: temp file, fsync, rename, dir fsync (another
/// filesystem: no rename across). A temp file of a failed copy is removed.
fn copy_durable(src: &Path, dir: &Path) -> Result<()> {
    let name = src.file_name().ok_or_else(|| Error::Invalid(format!("{}: no file name", src.display())))?;
    let dst = dir.join(name);
    let tmp = dir.join(format!("{}.tmp", name.to_string_lossy()));
    let r = (|| -> Result<()> {
        std::fs::copy(src, &tmp)?;
        std::fs::File::open(&tmp)?.sync_all()?;
        std::fs::rename(&tmp, &dst)?;
        wal::sync_dir(dir)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

static MOVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Moves the sealed sections of `dir` that end at or below the committed base `base` (and
/// their indexes) to `adir`: copy (idx, then log), fsync, then unlink in `dir` (log, then
/// idx). Only a section with a sane index or an old-format one moves (one whose index is
/// still being built waits for the next call). A crash between copy and unlink leaves the
/// same bytes in both dirs; the next call copies again and unlinks. Returns the number moved.
/// The open section and every section above the base stay: the store's replay never needs
/// a file of `adir`.
pub fn move_sealed(dir: &Path, adir: &Path, base: u64) -> Result<usize> {
    let _g = MOVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !adir.is_dir() {
        return Err(Error::Invalid(format!("archive dir {} is missing or not a directory", adir.display())));
    }
    let segs = wal::segments(dir)?;
    let mut n = 0;
    for i in 0..segs.len().saturating_sub(1) {
        let end = segs[i + 1].0 - 1;
        if end > base {
            break;
        }
        let log = &segs[i].1;
        let old = wal::first_is_v1(log)?;
        if !old && !index_sane(log) {
            continue;
        }
        let ip = index_path(log);
        if ip.exists() {
            copy_durable(&ip, adir)?;
        }
        copy_durable(log, adir)?;
        std::fs::remove_file(log)?;
        let _ = std::fs::remove_file(&ip);
        wal::sync_dir(dir)?;
        n += 1;
    }
    // an index left in dir by a crash between the two unlinks (its log is already in adir)
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "idx") {
            let w = p.with_extension("wal");
            if !w.exists() && w.file_name().is_some_and(|f| adir.join(f).exists()) {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    Ok(n)
}

/// The block time of a block from its raw bytes (the node's header decoder): the history
/// trim reads it from a sealed section's last record.
#[derive(Clone, Default)]
pub struct TimeOf(pub Option<Arc<dyn Fn(&[u8]) -> Option<u64> + Send + Sync>>);

impl std::fmt::Debug for TimeOf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TimeOf({})", if self.0.is_some() { "set" } else { "none" })
    }
}

/// The block time of a sealed section's last block: its index names the last record, whose
/// raw block bytes `tf` decodes. None: no index, an old-format (v1) record, a block applied
/// without its bytes, or no decoder.
pub fn last_time(log: &Path, tf: &TimeOf) -> Option<u64> {
    let f = tf.0.as_ref()?;
    let x = Index::parse(std::fs::read(index_path(log)).ok()?).ok()?;
    let n = x.n_blocks().checked_sub(1)?;
    let off = x.offset(n);
    let file = std::fs::File::open(log).ok()?;
    let mut h = [0u8; 12];
    file.read_exact_at(&mut h, off).ok()?;
    let len = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
    let mut b = vec![0u8; 12 + len];
    file.read_exact_at(&mut b, off).ok()?;
    let (_, raw) = wal::raw_at(&b, 0)?.v2?;
    f(raw)
}

/// The history trim: deletes the sealed sections (log and index, in the db dir or the
/// archive dir) at or below `base` whose last block is more than `keep_s` seconds of block
/// time older than `newest` (None: the newest sealed section's last block time). The last
/// section (the open log) is never touched, nor a section still waiting for its index. A
/// section of unknown time goes when a later section is old (block times never decrease).
/// One line per deleted section; returns how many.
pub fn trim_sealed(dir: &Path, adir: Option<&Path>, base: u64, newest: Option<u64>, keep_s: u64, tf: &TimeOf) -> Result<usize> {
    let _g = MOVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // every section by first block, with its copies (a move cut by a crash leaves two)
    let mut secs: std::collections::BTreeMap<u64, Vec<PathBuf>> = Default::default();
    for d in std::iter::once(dir).chain(adir.filter(|a| a.is_dir())) {
        for (first, p) in wal::segments(d)? {
            secs.entry(first).or_default().push(p);
        }
    }
    let v: Vec<(u64, Vec<PathBuf>)> = secs.into_iter().collect();
    // sealed: all but the last; (first, last block, copies)
    let sealed: Vec<(u64, u64, &Vec<PathBuf>)> = v.windows(2).map(|w| (w[0].0, w[1].0 - 1, &w[0].1)).collect();
    let Some(newest) = newest.or_else(|| sealed.iter().rev().find_map(|s| last_time(&s.2[0], tf))) else { return Ok(0) };
    let Some(cut) = newest.checked_sub(keep_s) else { return Ok(0) };
    let mut old = false;
    let mut n = 0;
    for (first, last, copies) in sealed.into_iter().rev() {
        if last > base || !copies.iter().all(|p| index_sane(p) || wal::first_is_v1(p).unwrap_or(false)) {
            continue;
        }
        let t = if old { None } else { last_time(&copies[0], tf) };
        old = old || t.is_some_and(|t| t < cut);
        if !old {
            continue;
        }
        for p in copies {
            let _ = std::fs::remove_file(index_path(p));
            std::fs::remove_file(p)?;
            if let Some(d) = p.parent() {
                wal::sync_dir(d)?;
            }
        }
        let tt = t.map(|t| format!("last block time {t}, ")).unwrap_or_default();
        println!("ARCHIVE TRIM log section blocks {first}..={last} deleted ({tt}history kept: {keep_s} s of block time before {newest})");
        n += 1;
    }
    Ok(n)
}

#[derive(Clone, Copy)]
struct Hdr {
    first: u64,
    n_blocks: u64,
    n_keys: u64,
    n_post: u64,
    words: u64,
    log_len: u64,
    k: u32,
}

impl Hdr {
    fn parse(b: &[u8]) -> Option<Hdr> {
        if b.len() < IHDR || &b[..8] != IMAGIC {
            return None;
        }
        let u = |i: usize| u64::from_le_bytes(b[8 + 8 * i..16 + 8 * i].try_into().unwrap());
        let h = Hdr { first: u(0), n_blocks: u(1), n_keys: u(2), n_post: u(3), words: u(4), log_len: u(5), k: u32::from_le_bytes(b[56..60].try_into().unwrap()) };
        (h.n_blocks <= MAX_SECTION && h.words.is_power_of_two() && h.k > 0 && h.k < 32 && h.n_keys < 1 << 32 && h.n_post < 1 << 40).then_some(h)
    }
    fn file_len(&self) -> u64 {
        IHDR as u64 + self.n_blocks * 8 + self.words * 8 + self.n_keys * ROW as u64 + self.n_post * 2 + 4
    }
}

/// A section index in memory.
pub struct Index {
    h: Hdr,
    b: Vec<u8>,
    blocks_at: usize,
    bloom_at: usize,
    rows_at: usize,
    post_at: usize,
}

impl Index {
    /// Parses and checks (sizes, crc) index bytes.
    pub fn parse(b: Vec<u8>) -> Result<Index> {
        let h = Hdr::parse(&b).ok_or_else(|| Error::Corrupt("index header".into()))?;
        if h.file_len() != b.len() as u64 {
            return corrupt("index size");
        }
        let n = b.len() - 4;
        if crc32c::crc32c(&b[..n]) != u32::from_le_bytes(b[n..].try_into().unwrap()) {
            return corrupt("index crc");
        }
        let blocks_at = IHDR;
        let bloom_at = blocks_at + h.n_blocks as usize * 8;
        let rows_at = bloom_at + h.words as usize * 8;
        let post_at = rows_at + h.n_keys as usize * ROW;
        Ok(Index { h, b, blocks_at, bloom_at, rows_at, post_at })
    }
    pub fn first(&self) -> u64 {
        self.h.first
    }
    pub fn n_blocks(&self) -> u64 {
        self.h.n_blocks
    }
    pub fn n_keys(&self) -> u64 {
        self.h.n_keys
    }
    pub fn size(&self) -> usize {
        self.b.len()
    }
    pub fn log_len(&self) -> u64 {
        self.h.log_len
    }
    /// Record offset of block first + j in the log.
    pub fn offset(&self, j: u64) -> u64 {
        let p = self.blocks_at + j as usize * 8;
        u64::from_le_bytes(self.b[p..p + 8].try_into().unwrap())
    }
    /// False: the key never changed in this section.
    pub fn maybe(&self, key: &Key) -> bool {
        let (a, kind, s) = key.parts();
        let (h1, h2) = bloom_hash(&a, kind, &s);
        let mask = self.h.words * 64 - 1;
        (0..self.h.k as u64).all(|i| {
            let bit = h1.wrapping_add(i.wrapping_mul(h2)) & mask;
            let p = self.bloom_at + (bit / 64) as usize * 8;
            u64::from_le_bytes(self.b[p..p + 8].try_into().unwrap()) & (1 << (bit % 64)) != 0
        })
    }
    fn row(&self, i: u64) -> (&[u8], u8, &[u8], u32) {
        let p = self.rows_at + i as usize * ROW;
        let r = &self.b[p..p + ROW];
        (&r[..32], r[68], &r[32..64], u32::from_le_bytes(r[64..68].try_into().unwrap()))
    }
    /// The blocks (offsets from first) where the key changed, ascending.
    pub fn changes(&self, key: &Key) -> Vec<u16> {
        let (a, kind, s) = key.parts();
        let (mut lo, mut hi) = (0u64, self.h.n_keys);
        while lo < hi {
            let m = (lo + hi) / 2;
            let (ra, rk, rs, _) = self.row(m);
            if (ra, rk, rs) < (&a[..], kind, &s[..]) {
                lo = m + 1;
            } else {
                hi = m;
            }
        }
        if lo == self.h.n_keys {
            return vec![];
        }
        let (ra, rk, rs, st) = self.row(lo);
        if (ra, rk, rs) != (&a[..], kind, &s[..]) {
            return vec![];
        }
        let end = if lo + 1 < self.h.n_keys { self.row(lo + 1).3 } else { self.h.n_post as u32 };
        (st..end).map(|i| {
            let p = self.post_at + i as usize * 2;
            u16::from_le_bytes(self.b[p..p + 2].try_into().unwrap())
        }).collect()
    }
}

// ---- lookup ----

struct Sec {
    first: u64,
    path: PathBuf,
    last: bool,
    idx: OnceLock<Arc<Index>>,
}

/// A read-only view of a store directory: the manifest's base (height H) and every log
/// section (in the db dir and, when given, the archive dir of moved sealed sections).
/// Answers the value of a key at any block N <= H that the sections cover.
pub struct Archive<B = Base> {
    base: B,
    value: fn(&B, &Key) -> Result<Value>,
    base_height: u64,
    secs: Vec<Sec>,
    adir: Option<PathBuf>,
    /// codes first logged above the base (forward reads), built at the first miss
    fwd_codes: OnceLock<HashMap<H256, Vec<u8>>>,
}

impl Archive {
    pub fn open(dir: &Path) -> Result<Archive> {
        Archive::open_dirs(dir, None)
    }

    /// `adir`: the archive dir (`--archive-dir`); a section in both dirs (a move cut by a
    /// crash: same bytes) is read from the db dir.
    pub fn open_dirs(dir: &Path, adir: Option<&Path>) -> Result<Archive> {
        let b = std::fs::read(dir.join("MANIFEST"))?;
        if b.len() != 12 {
            return Err(Error::Invalid("a fold is in progress (MANIFEST v2: the base may be punched): open the archive after its commit".into()));
        }
        if crc32c::crc32c(&b[..8]) != u32::from_le_bytes(b[8..].try_into().unwrap()) {
            return corrupt("manifest crc");
        }
        let h = u64::from_le_bytes(b[..8].try_into().unwrap());
        let base = Base::open(&dir.join(format!("base-{h:020}.bin")))?;
        Self::with_base(base, h, dir, adir, |b, key| Ok(match key {
            Key::Acct(a) => Value::Acct(b.account(a)?.map(|r| r.acct)),
            Key::Slot(a, s) => Value::Slot(b.slot(a, s)?.unwrap_or([0; 32])),
        }))
    }

    /// The base file (its mapping: residency and page drops of a replay build).
    pub fn base(&self) -> &Base {
        &self.base
    }

    /// A code by hash from the base (a fold keeps every code, so this holds every code
    /// stored up to the base height).
    pub fn base_code(&self, h: &H256) -> Result<Option<Vec<u8>>> {
        if let Some(c) = self.base.code(h)? {
            return Ok(Some(c.to_vec()));
        }
        // a code first logged above the base (forward reads)
        if self.top_height() > self.base_height {
            if self.fwd_codes.get().is_none() {
                let mut m = HashMap::new();
                for n in self.base_height + 1..=self.top_height() {
                    let (w, _) = self.block(n)?;
                    for (k, c) in w.codes {
                        m.entry(k).or_insert(c);
                    }
                }
                let _ = self.fwd_codes.set(m);
            }
            return Ok(self.fwd_codes.get().unwrap().get(h).cloned());
        }
        Ok(None)
    }

    /// Number of storage frames of the base (tools: `base_frame_entries` per thread).
    pub fn base_frames(&self) -> u64 {
        self.base.h.n_frames
    }

    /// Every (account hash, slot hash, value) of base storage frame i (tools: pool discovery by
    /// the addresses that state refers to).
    pub fn base_frame_entries(&self, i: u64, f: impl FnMut(&H256, &H256, &[u8])) -> Result<()> {
        self.base.frame_entries(i, f)
    }

    /// Every (slot hash, value) of an account hash in the base (tools).
    pub fn base_slots_of(&self, a: &H256, out: &mut Vec<(H256, H256)>) -> Result<()> {
        self.base.slots_range(a, &[0u8; 32], None, out)
    }

    /// The base's account record of an account hash (tools).
    pub fn base_account(&self, k: &H256) -> Result<Option<crate::base::AcctRec>> {
        self.base.account(k)
    }

    /// Every code of the base, in hash order (tools: pool discovery by code).
    pub fn base_codes(&self, mut f: impl FnMut(&H256, &[u8])) -> Result<()> {
        for i in 0..self.base.h.n_codes {
            let (h, c) = self.base.code_at(i)?;
            f(&h, c);
        }
        Ok(())
    }

}

impl<'a> Archive<&'a crate::Store> {
    /// Historical reads under the store lock. A second Firewood open would compete with the writer.
    pub fn at(store: &'a crate::Store) -> Result<Self> {
        let cfg = store.config();
        Self::with_base(store, store.height(), &cfg.dir, cfg.archive_dir.as_deref(), |s, key| {
            let current = s.at(None);
            Ok(match key {
                Key::Acct(a) => Value::Acct(current.account_hashed(a)?),
                Key::Slot(a, k) => Value::Slot(current.storage_hashed(a, k)?),
            })
        })
    }

    pub fn base_code(&self, h: &H256) -> Result<Option<Vec<u8>>> {
        Ok(self.base.at(None).code(h)?.map(|c| c.to_vec()))
    }
}

impl<B> Archive<B> {
    fn with_base(base: B, h: u64, dir: &Path, adir: Option<&Path>, value: fn(&B, &Key) -> Result<Value>) -> Result<Self> {
        let mut segs = wal::segments(dir)?;
        let open = segs.last().map(|x| x.0);
        if let Some(ad) = adir {
            let have: std::collections::BTreeSet<u64> = segs.iter().map(|x| x.0).collect();
            segs.extend(wal::segments(ad)?.into_iter().filter(|x| !have.contains(&x.0)));
            segs.sort();
        }
        let secs = segs.into_iter().map(|(first, path)| Sec { first, path, last: Some(first) == open, idx: OnceLock::new() }).collect();
        Ok(Archive { base, value, base_height: h, secs, adir: adir.map(|p| p.to_owned()), fwd_codes: OnceLock::new() })
    }

    /// The section's log path; a file moved to the archive dir after this view was opened
    /// is found there.
    fn log_path(&self, i: usize) -> PathBuf {
        let p = &self.secs[i].path;
        match (&self.adir, p.file_name()) {
            (Some(ad), Some(f)) if !p.exists() && ad.join(f).exists() => ad.join(f),
            _ => p.clone(),
        }
    }

    fn sec_name(&self, i: usize) -> String {
        self.secs[i].path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default()
    }

    pub fn base_height(&self) -> u64 {
        self.base_height
    }

    /// The last block the sections hold (at least the base height): forward reads reach it.
    pub fn top_height(&self) -> u64 {
        let mut t = self.base_height;
        if let Some(i) = self.secs.len().checked_sub(1) {
            if let Ok(x) = self.index(i) {
                t = t.max(self.secs[i].first + x.n_blocks() - 1);
            }
        }
        t
    }

    /// The value of `key` after block n above the base: its last write in base+1 ..= n
    /// (the record's new value; a delete or a storage wipe leaves a slot 0), else the base
    /// value. The sections must cover base+1 ..= n without a gap.
    fn get_fwd(&self, key: &Key, n: u64) -> Result<Value> {
        let h = self.base_height;
        if n > self.top_height() {
            return Err(Error::Invalid(format!("block {n} is above the last logged block {}", self.top_height())));
        }
        let mut i = self.secs.iter().rposition(|s| s.first <= n).ok_or_else(|| Error::Invalid(format!("block {n} is in no log section")))?;
        let mut hi = n;
        loop {
            let s = &self.secs[i];
            let x = self.index(i)?;
            let end = s.first + x.n_blocks();
            if end <= hi {
                return Err(Error::Invalid(format!("blocks {end}..={hi} are in no log section")));
            }
            let lo = s.first.max(h + 1);
            if x.maybe(key) {
                if let Some(j) = x.changes(key).into_iter().rev().find(|j| s.first + *j as u64 <= hi && s.first + *j as u64 >= lo) {
                    let (w, _, _) = self.record(i, j as u64)?;
                    return fwd_value(&w, key)?.ok_or_else(|| Error::Corrupt(format!("block {}: the index lists a change of the key, the record has none", s.first + j as u64)));
                }
            }
            if lo <= h + 1 {
                break;
            }
            hi = s.first - 1;
            i = i.checked_sub(1).ok_or_else(|| Error::Invalid(format!("blocks {}..={hi} are in no log section", h + 1)))?;
        }
        (self.value)(&self.base, key)
    }

    /// The section's index: its file when that is whole and matches the log, else built
    /// in memory by the same one-pass function (a broken file is reported).
    pub fn index(&self, i: usize) -> Result<Arc<Index>> {
        let s = &self.secs[i];
        if let Some(x) = s.idx.get() {
            return Ok(x.clone());
        }
        let lp = self.log_path(i);
        let ip = index_path(&lp);
        let log_len = std::fs::metadata(&lp)?.len();
        let x = match std::fs::read(&ip) {
            Ok(b) => match Index::parse(b) {
                Ok(x) if x.h.log_len == log_len && x.h.first == s.first => Some(x),
                _ => {
                    eprintln!("ARCHIVE INDEX {}: broken or stale, built in memory (delete it; the store builds it again at its next start)", ip.display());
                    None
                }
            },
            Err(_) => None,
        };
        let x = match x {
            Some(x) => x,
            None if wal::first_is_v1(&lp)? => {
                let end = self.secs.get(i + 1).map(|n| format!("{}", n.first - 1)).unwrap_or_default();
                return Err(Error::Invalid(format!("log section {} (blocks {}..{end}) is old format (written without archive mode): no history here", self.sec_name(i), s.first)));
            }
            None => Index::parse(build_index(&lp, s.last)?)?,
        };
        let x = Arc::new(x);
        let _ = s.idx.set(x.clone());
        Ok(x)
    }

    fn record(&self, i: usize, j: u64) -> Result<(BlockWrites, Vec<u8>, Vec<u8>)> {
        let x = self.index(i)?;
        let off = x.offset(j);
        let f = std::fs::File::open(self.log_path(i))?;
        let mut h = [0u8; 12];
        f.read_exact_at(&mut h, off)?;
        let len = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
        let mut b = vec![0u8; 12 + len];
        f.read_exact_at(&mut b, off)?;
        let r = wal::raw_at(&b, 0).ok_or_else(|| Error::Corrupt(format!("log {} at {off}: bad record", self.secs[i].path.display())))?;
        let (olds, raw) = r.v2.ok_or_else(|| Error::Corrupt("v1 record: no old values".into()))?;
        let (w, _) = BlockWrites::decode(r.writes)?;
        if w.height != self.secs[i].first + j {
            return corrupt(format!("log {}: record {j} is block {}", self.secs[i].path.display(), w.height));
        }
        Ok((w, olds.to_vec(), raw.to_vec()))
    }

    /// The value of `key` after block `n`.
    pub fn get(&self, key: &Key, n: u64) -> Result<Value> {
        let h = self.base_height;
        if n > h {
            return self.get_fwd(key, n);
        }
        // blocks (n, h] must be covered by the sections, in order; only the sections on that
        // path are touched (an old-format section elsewhere does not matter)
        let mut next = n + 1;
        let mut i = self.secs.iter().rposition(|s| s.first <= next).unwrap_or(0);
        while next <= h {
            let Some(s) = self.secs.get(i) else { break };
            if s.first > next {
                return Err(Error::Invalid(format!("blocks {next}..{} are in no log section", s.first - 1)));
            }
            let x = self.index(i)?;
            let end = s.first + x.n_blocks();
            if end <= next {
                return Err(Error::Invalid(format!("blocks {next}..={h} are in no log section ({} ends at {})", self.sec_name(i), end - 1)));
            }
            if x.maybe(key) {
                let from = (next - s.first) as u16;
                if let Some(j) = x.changes(key).into_iter().find(|j| *j >= from) {
                    let m = s.first + j as u64;
                    if m > h {
                        // the next change is above the base: the base value holds at n
                        next = h + 1;
                        break;
                    }
                    let (w, olds, _) = self.record(i, j as u64)?;
                    return old_value(&w, &olds, key)?.ok_or_else(|| Error::Corrupt(format!("block {m}: the index lists a change of the key, the record has none")));
                }
            }
            next = end;
            i += 1;
        }
        if next <= h {
            return Err(Error::Invalid(format!("blocks {next}..={h} are in no log section")));
        }
        (self.value)(&self.base, key)
    }

    /// The raw block bytes of block n (empty when the block was applied without them).
    pub fn block_raw(&self, n: u64) -> Result<Vec<u8>> {
        for i in (0..self.secs.len()).rev() {
            if self.secs[i].first <= n {
                let x = self.index(i)?;
                let j = n - self.secs[i].first;
                if j >= x.n_blocks() {
                    break;
                }
                return Ok(self.record(i, j)?.2);
            }
        }
        Err(Error::Invalid(format!("block {n} is in no log section")))
    }

    /// The decoded record of block n: writes and old values (tests and tools).
    pub fn block(&self, n: u64) -> Result<(BlockWrites, Vec<u8>)> {
        for i in (0..self.secs.len()).rev() {
            if self.secs[i].first <= n {
                let x = self.index(i)?;
                let j = n - self.secs[i].first;
                if j >= x.n_blocks() {
                    break;
                }
                let (w, o, _) = self.record(i, j)?;
                return Ok((w, o));
            }
        }
        Err(Error::Invalid(format!("block {n} is in no log section")))
    }
}
