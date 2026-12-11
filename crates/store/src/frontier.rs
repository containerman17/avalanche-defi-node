//! The moving frontier of a fold: base reads during a fold, and the fold's progress record.
//!
//! A fold writes the new base in key order (accounts with their slots by account hash, codes
//! last). After each piece is on disk and recorded, the frontier moves: a key below it is read
//! from the new file, a key at or above it from the old file. `Reader` owns every base read of
//! the store; outside a fold it is the plain base.
//!
//! Layers (`overlay::View`): a read on either side of the frontier consults the same layers as
//! before the fold, the frozen overlay (the writes merged into the new base) and the live
//! overlay (the writes since the freeze), over the base side the frontier names. Below the
//! frontier that base already holds old + frozen; reading the frozen overlay over it again
//! gives the same answer, because the merge is the overlay rule itself: a frozen value wins
//! (and is in the new base as is, zero = absent), a frozen wipe hides every base slot of the
//! account (the new base has none of them), a frozen delete hides the account (the new base
//! lacks it), a storage root comes from the cut tries or the overlay's `sroot` before the
//! base record (the new record carries the same root). So every read returns what it returns
//! with the old base alone, on both sides and while the frontier moves.

use crate::base::{AcctRec, Base, FrameIter, Probe, WState, AREC, CHUNK, FRAME};
use crate::types::*;
use memmap2::{Mmap, MmapOptions};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{fence, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const TOPN: usize = 65537;
const SIDX: usize = 72;

/// One published frontier (immutable once published).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    /// every account and slot is in the new file (the account part of the fold is done)
    pub all: bool,
    /// an account k is in the new file when k < acct
    pub acct: H256,
    /// a slot (a, s) is in the new file when (a, s) < (sa, ss)
    pub sa: H256,
    pub ss: H256,
    /// account records and storage frames wholly on disk in the new file
    pub n_acct: u64,
    pub n_frames: u64,
}

impl Bound {
    pub const NONE: Bound = Bound { all: false, acct: [0; 32], sa: [0; 32], ss: [0; 32], n_acct: 0, n_frames: 0 };
    fn acct_below(&self, k: &H256) -> bool {
        self.all || *k < self.acct
    }
    fn slot_below(&self, a: &H256, s: &H256) -> bool {
        self.all || (a, s) < (&self.sa, &self.ss)
    }
}

/// The written part of a fold's new base, readable while the fold writes the rest: the
/// account table and the frames through the file's mapping, the frame index through its
/// sidecar's, the top tables and chunk crcs as the writer publishes them. Only what a
/// published `Bound` covers is read.
pub struct Partial {
    pub path: PathBuf,
    m: Mmap,
    sm: Mmap,
    acct_off: u64,
    stor_off: u64,
    pub(crate) acrc: Vec<AtomicU32>,
    pub(crate) atop: Vec<AtomicU64>,
    pub(crate) stop: Vec<AtomicU64>,
    achk: Vec<AtomicU64>,
    fchk: Vec<AtomicU64>,
    /// the frame count the mappings cover
    pub frames_bound: u64,
    /// the new base's height (the access log's file name)
    height: u64,
}

fn zeroed<T>(n: usize) -> Vec<T> {
    // atomics of all-zero bits straight from the allocator's zeroed pages (only touched
    // parts cost RAM)
    let layout = std::alloc::Layout::array::<T>(n.max(1)).unwrap();
    unsafe {
        let p = std::alloc::alloc_zeroed(layout) as *mut T;
        assert!(!p.is_null());
        Vec::from_raw_parts(p, n, n.max(1))
    }
}

impl Partial {
    /// The new base at `path` (being written by a fold's writer: `acct_cap` accounts reserved,
    /// at most `frames_bound` frames) and its frame index sidecar; `height`: the fold's.
    pub fn new(path: &Path, acct_cap: u64, frames_bound: u64, height: u64) -> Result<Partial> {
        let tbl = (acct_cap * AREC as u64).div_ceil(CHUNK as u64) * CHUNK as u64;
        let acct_off = crate::base::HDR as u64;
        let stor_off = acct_off + tbl;
        let len = stor_off + frames_bound * FRAME as u64;
        let f = File::options().read(true).write(true).create(true).truncate(false).open(path)?;
        // the mapping runs past the file's end: only written pages are read
        let m = unsafe { MmapOptions::new().len(len as usize).map(&f)? };
        let (sp, _) = crate::base::sidecars(path);
        let sf = File::options().read(true).write(true).create(true).truncate(false).open(&sp)?;
        let sm = unsafe { MmapOptions::new().len((frames_bound as usize * SIDX).max(1)).map(&sf)? };
        let nchunks = (tbl / CHUNK as u64) as usize;
        let mx = |n: usize| -> Vec<AtomicU64> { (0..n).map(|_| AtomicU64::new(u64::MAX)).collect() };
        Ok(Partial {
            path: path.to_path_buf(),
            m,
            sm,
            acct_off,
            stor_off,
            acrc: zeroed(nchunks),
            atop: mx(TOPN),
            stop: mx(TOPN),
            achk: zeroed(nchunks.div_ceil(64)),
            fchk: zeroed((frames_bound as usize).div_ceil(64)),
            frames_bound,
            height,
        })
    }

    /// The sampled access log of a read of the new base (region 0 accounts, 1 frames).
    fn stamp(&self, off: usize, len: usize) {
        let so = self.stor_off;
        crate::base::stamp(self.height, &self.m, off, len, |o| (o >= so) as usize);
    }

    fn checked(bm: &[AtomicU64], i: u64) -> bool {
        bm[(i / 64) as usize].load(Ordering::Relaxed) & (1 << (i % 64)) != 0
    }

    fn acct_at(&self, i: u64) -> Result<AcctRec> {
        let off = i * AREC as u64;
        for c in off / CHUNK as u64..=(off + AREC as u64 - 1) / CHUNK as u64 {
            if !Self::checked(&self.achk, c) {
                let p = (self.acct_off + c * CHUNK as u64) as usize;
                if crc32c::crc32c(&self.m[p..p + CHUNK]) != self.acrc[c as usize].load(Ordering::Relaxed) {
                    return corrupt(format!("fold: new base account chunk {c} crc"));
                }
                self.achk[(c / 64) as usize].fetch_or(1 << (c % 64), Ordering::Relaxed);
            }
        }
        let p = (self.acct_off + off) as usize;
        self.stamp(p, AREC);
        Ok(AcctRec::decode(&self.m[p..p + AREC]))
    }

    /// The ordinal range of the accounts on disk whose hash starts with k's 2-byte prefix (or
    /// later ones).
    fn acct_range(&self, k: &H256, b: &Bound) -> (u64, u64) {
        let t = u16::from_be_bytes([k[0], k[1]]) as usize;
        let lo = self.atop[t].load(Ordering::Relaxed).min(b.n_acct);
        let hi = self.atop[t + 1].load(Ordering::Relaxed).min(b.n_acct);
        (lo, hi.max(lo))
    }

    fn lower_bound(&self, k: &H256, b: &Bound) -> Result<u64> {
        let (mut lo, mut hi) = self.acct_range(k, b);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.acct_at(mid)?.hash < *k {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    /// Account k < b.acct.
    pub fn account(&self, k: &H256, b: &Bound) -> Result<Option<AcctRec>> {
        let i = self.lower_bound(k, b)?;
        if i < b.n_acct {
            let r = self.acct_at(i)?;
            if r.hash == *k {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// Accounts in [lo, hi) with hi <= b.acct (unless b.all).
    pub fn accts_range(&self, lo: &H256, hi: Option<&H256>, b: &Bound, out: &mut Vec<AcctRec>) -> Result<()> {
        let mut i = self.lower_bound(lo, b)?;
        while i < b.n_acct {
            let r = self.acct_at(i)?;
            if hi.is_some_and(|h| r.hash >= *h) {
                break;
            }
            out.push(r);
            i += 1;
        }
        Ok(())
    }

    fn sidx(&self, i: u64) -> &[u8] {
        let p = i as usize * SIDX;
        // the sidecar's pages are logged as the index region, page numbers of the sidecar
        crate::base::stamp(self.height, &self.sm, p, SIDX, |_| 3);
        &self.sm[p..p + SIDX]
    }

    fn frame(&self, i: u64) -> Result<&[u8]> {
        let e = self.sidx(i);
        let used = u32::from_le_bytes(e[68..72].try_into().unwrap()) as usize;
        let p = (self.stor_off + i * FRAME as u64) as usize;
        let fr = &self.m[p..p + FRAME];
        self.stamp(p, FRAME);
        if !Self::checked(&self.fchk, i) {
            if crc32c::crc32c(fr) != u32::from_le_bytes(e[64..68].try_into().unwrap()) || used > FRAME {
                return corrupt(format!("fold: new base storage frame {i} crc"));
            }
            self.fchk[(i / 64) as usize].fetch_or(1 << (i % 64), Ordering::Relaxed);
        }
        Ok(&fr[..used])
    }

    /// The frame on disk that holds (a, s) if present.
    fn frame_for(&self, a: &H256, s: &H256, b: &Bound) -> Option<u64> {
        let t = u16::from_be_bytes([a[0], a[1]]) as usize;
        let nf = b.n_frames;
        let mut lo = self.stop[t].load(Ordering::Relaxed).min(nf);
        let mut hi = self.stop[t + 1].load(Ordering::Relaxed).min(nf).max(lo);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let e = self.sidx(mid);
            if (&e[..32], &e[32..64]) <= (&a[..], &s[..]) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo.checked_sub(1)
    }

    /// Slot (a, s) < (b.acct, b.slot).
    pub fn slot(&self, a: &H256, s: &H256, b: &Bound) -> Result<Option<H256>> {
        let Some(f) = self.frame_for(a, s, b) else { return Ok(None) };
        let mut it = FrameIter::new(self.frame(f)?)?;
        while let Some((ea, es, v)) = it.next()? {
            match (ea, es).cmp(&(a, s)) {
                std::cmp::Ordering::Less => continue,
                std::cmp::Ordering::Equal => {
                    let mut out = [0u8; 32];
                    out[32 - v.len()..].copy_from_slice(v);
                    return Ok(Some(out));
                }
                std::cmp::Ordering::Greater => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Slots of a in [lo, hi), all below the frontier.
    pub fn slots_range(&self, a: &H256, lo: &H256, hi: Option<&H256>, b: &Bound, out: &mut Vec<(H256, H256)>) -> Result<()> {
        let mut f = self.frame_for(a, lo, b).unwrap_or(0);
        while f < b.n_frames {
            let e = self.sidx(f);
            if &e[..32] > &a[..] {
                break;
            }
            let mut it = FrameIter::new(self.frame(f)?)?;
            while let Some((ea, es, v)) = it.next()? {
                if ea < a || (ea == a && es < lo) {
                    continue;
                }
                if ea > a || hi.is_some_and(|h| es >= h) {
                    return Ok(());
                }
                let mut w = [0u8; 32];
                w[32 - v.len()..].copy_from_slice(v);
                out.push((*es, w));
            }
            f += 1;
        }
        Ok(())
    }
}

/// What the fold thread and the readers share.
pub struct Shared {
    front: AtomicPtr<Bound>,
    /// every bound ever published (freed with the share: a reader may hold any of them)
    owned: Mutex<Vec<Box<Bound>>>,
    pub new: Arc<Partial>,
}

impl Shared {
    pub fn new(new: Arc<Partial>, b: Bound) -> Shared {
        let s = Shared { front: AtomicPtr::new(std::ptr::null_mut()), owned: Mutex::new(Vec::new()), new };
        s.publish(b);
        s
    }

    /// The current frontier: one atomic load.
    #[inline]
    pub fn bound(&self) -> &Bound {
        unsafe { &*self.front.load(Ordering::Acquire) }
    }

    /// Moves the frontier (the fold thread, after the piece is on disk and recorded).
    pub fn publish(&self, b: Bound) {
        let bx = Box::new(b);
        let p = &*bx as *const Bound as *mut Bound;
        self.owned.lock().unwrap().push(bx);
        self.front.store(p, Ordering::Release);
    }
}

/// Every base read of the store: the base, or during a fold the old base and the new one
/// split at the moving frontier.
#[derive(Clone)]
pub struct Reader {
    pub(crate) cur: Arc<Base>,
    pub(crate) fold: Option<Arc<Shared>>,
}

impl Reader {
    pub fn new(cur: Arc<Base>) -> Reader {
        Reader { cur, fold: None }
    }

    /// The committed base (the old one while a fold runs).
    pub fn base(&self) -> &Base {
        &self.cur
    }

    /// The fold's share while a fold runs.
    pub fn share(&self) -> Option<&Arc<Shared>> {
        self.fold.as_ref()
    }

    /// A read routed by the frontier. A read of the old side checks the frontier again
    /// afterwards: if it moved past the key meanwhile, the old pages may be punched, so the
    /// read is done again on the new side (a punch follows only a published frontier, and only
    /// below the key's 2-byte prefix bucket of that frontier).
    #[inline]
    fn route<T>(&self, below: impl Fn(&Bound) -> bool, new: impl Fn(&Partial, &Bound) -> Result<T>, old: impl Fn(&Base) -> Result<T>) -> Result<T> {
        let Some(sh) = &self.fold else { return old(&self.cur) };
        let mut b = sh.bound();
        loop {
            if below(b) {
                return new(&sh.new, b);
            }
            let r = old(&self.cur);
            fence(Ordering::Acquire);
            let b2 = sh.bound();
            if std::ptr::eq(b, b2) || !below(b2) {
                return r;
            }
            b = b2;
        }
    }

    pub fn account(&self, k: &H256) -> Result<Option<AcctRec>> {
        self.route(|b| b.acct_below(k), |n, b| n.account(k, b), |o| o.account(k))
    }

    /// A probing read (`Base::*_probe`) routed by the frontier: the fold's new side, or an
    /// old-side read the frontier passed meanwhile, is unknown.
    fn route_probe<T>(&self, p: &mut Probe, below: impl Fn(&Bound) -> bool, old: impl FnOnce(&Base, &mut Probe) -> Option<T>) -> Option<T> {
        let Some(sh) = &self.fold else { return old(&self.cur, p) };
        let b = sh.bound();
        if !below(b) {
            let r = old(&self.cur, p);
            fence(Ordering::Acquire);
            let b2 = sh.bound();
            if std::ptr::eq(b, b2) || !below(b2) {
                return r;
            }
        }
        p.unknown += 1;
        None
    }

    pub fn account_probe(&self, k: &H256, p: &mut Probe) -> Option<Option<AcctRec>> {
        self.route_probe(p, |b| b.acct_below(k), |o, p| o.account_probe(k, p))
    }

    pub fn slot_probe(&self, a: &H256, s: &H256, p: &mut Probe) -> Option<Option<H256>> {
        self.route_probe(p, |b| b.slot_below(a, s), |o, p| o.slot_probe(a, s, p))
    }

    pub fn code_probe(&self, h: &H256, p: &mut Probe) -> Option<Option<&[u8]>> {
        self.cur.code_probe(h, p)
    }

    pub fn slot(&self, a: &H256, s: &H256) -> Result<Option<H256>> {
        self.route(|b| b.slot_below(a, s), |n, b| n.slot(a, s, b), |o| o.slot(a, s))
    }

    /// Codes are read from the old base until the switch (the new base writes them last).
    pub fn code(&self, h: &H256) -> Result<Option<&[u8]>> {
        self.cur.code(h)
    }

    /// Slots of account a in [lo, hi): the part below the frontier from the new file, the
    /// rest from the old one.
    pub fn slots_range(&self, a: &H256, lo: &H256, hi: Option<&H256>, out: &mut Vec<(H256, H256)>) -> Result<()> {
        let Some(sh) = &self.fold else { return self.cur.slots_range(a, lo, hi, out) };
        let n0 = out.len();
        loop {
            let b = sh.bound();
            let r = (|| {
                if b.all || *a < b.sa {
                    return sh.new.slots_range(a, lo, hi, b, out);
                }
                if *a > b.sa || *lo >= b.ss {
                    return self.cur.slots_range(a, lo, hi, out);
                }
                // a is the frontier's account: [lo, ss) new, [ss, hi) old
                let mid = match hi {
                    Some(h) if *h <= b.ss => *h,
                    _ => b.ss,
                };
                sh.new.slots_range(a, lo, Some(&mid), b, out)?;
                if hi.is_none_or(|h| *h > b.ss) {
                    self.cur.slots_range(a, &b.ss, hi, out)?;
                }
                Ok(())
            })();
            fence(Ordering::Acquire);
            if std::ptr::eq(b, sh.bound()) {
                return r;
            }
            out.truncate(n0); // the frontier moved during an old-side read: again
        }
    }

    /// Account records in [lo, hi): below the frontier from the new file, the rest from the
    /// old one.
    pub fn accts_range(&self, lo: &H256, hi: Option<&H256>, out: &mut Vec<AcctRec>) -> Result<()> {
        let Some(sh) = &self.fold else { return self.cur.accts_range(lo, hi, out) };
        let n0 = out.len();
        loop {
            let b = sh.bound();
            let r = (|| {
                if b.all || hi.is_some_and(|h| *h <= b.acct) {
                    return sh.new.accts_range(lo, hi, b, out);
                }
                if *lo >= b.acct {
                    return self.cur.accts_range(lo, hi, out);
                }
                sh.new.accts_range(lo, Some(&b.acct), b, out)?;
                self.cur.accts_range(&b.acct, hi, out)
            })();
            fence(Ordering::Acquire);
            if std::ptr::eq(b, sh.bound()) {
                return r;
            }
            out.truncate(n0);
        }
    }
}

// ---- the fold's progress record (MANIFEST v2) ----

/// Where a fold is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stage {
    /// merging accounts and slots; the merge continues at account `.0` (not yet handed to the
    /// writer), or, when `.1` is set, inside account `.0` (already handed over) at slot `.1`
    Merge(H256, Option<H256>),
    /// the account table and every frame are on disk; codes and the index follow
    AcctsDone,
    /// the new base and its top file are complete and synced
    Complete,
}

/// The fold progress: the MANIFEST while a fold that may have punched the old base is
/// uncommitted. `old` is the committed base (and the log replay's start), `height` the freeze
/// height and the new base's, `front` the durable frontier (every key below it is in the new
/// file on disk; the old base is punched at most below its prefix bucket).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    pub old: u64,
    pub height: u64,
    pub stage: Stage,
    pub front: Bound,
    pub w: WState,
}

const PMAGIC: &[u8; 8] = b"DNFOLD01";

struct Enc(Vec<u8>);
impl Enc {
    fn u8(&mut self, v: u8) {
        self.0.push(v)
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes())
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes())
    }
    fn h(&mut self, v: &H256) {
        self.0.extend_from_slice(v)
    }
    fn oh(&mut self, v: &Option<H256>) {
        self.u8(v.is_some() as u8);
        self.h(&v.unwrap_or([0; 32]));
    }
    fn ohh(&mut self, v: &Option<(H256, H256)>) {
        self.u8(v.is_some() as u8);
        let (a, b) = v.unwrap_or(([0; 32], [0; 32]));
        self.h(&a);
        self.h(&b);
    }
    fn bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
    }
}

struct Dec<'a>(&'a [u8], usize);
impl Dec<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        if self.1 + n > self.0.len() {
            return corrupt("fold progress: truncated");
        }
        self.1 += n;
        Ok(&self.0[self.1 - n..self.1])
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn h(&mut self) -> Result<H256> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn oh(&mut self) -> Result<Option<H256>> {
        let s = self.u8()?;
        let h = self.h()?;
        Ok((s != 0).then_some(h))
    }
    fn ohh(&mut self) -> Result<Option<(H256, H256)>> {
        let s = self.u8()?;
        let (a, b) = (self.h()?, self.h()?);
        Ok((s != 0).then_some((a, b)))
    }
    fn bytes(&mut self) -> Result<Vec<u8>> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
}

impl Progress {
    /// `old u64 | magic 8 | ... | crc32c u32` (the first 8 bytes are the committed height, as
    /// in the 12-byte MANIFEST v1; any other length is a fold in progress).
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc(Vec::with_capacity(2 * TOPN * 8 + 4096));
        e.u64(self.old);
        e.0.extend_from_slice(PMAGIC);
        e.u64(self.height);
        match &self.stage {
            Stage::Merge(a, s) => {
                e.u8(0);
                e.h(a);
                e.oh(s);
            }
            Stage::AcctsDone => {
                e.u8(1);
                e.h(&[0; 32]);
                e.oh(&None);
            }
            Stage::Complete => {
                e.u8(2);
                e.h(&[0; 32]);
                e.oh(&None);
            }
        }
        let b = &self.front;
        e.u8(b.all as u8);
        e.h(&b.acct);
        e.h(&b.sa);
        e.h(&b.ss);
        e.u64(b.n_acct);
        e.u64(b.n_frames);
        let w = &self.w;
        for v in [w.acap, w.frames_bound, w.apos, w.n_accounts, w.n_frames, w.n_slots, w.sidx_len, w.n_acrc] {
            e.u64(v);
        }
        e.u32(w.sidx_crc);
        e.u32(w.acrc_crc);
        e.bytes(&w.abuf);
        e.oh(&w.last_acct);
        e.bytes(&w.frame);
        e.ohh(&w.frame_first);
        e.oh(&w.frame_acct);
        e.ohh(&w.last_slot);
        for t in [&w.atop, &w.stop] {
            e.u32(t.len() as u32);
            for v in t.iter() {
                e.u64(*v);
            }
        }
        let c = crc32c::crc32c(&e.0);
        e.u32(c);
        e.0
    }

    pub fn decode(b: &[u8]) -> Result<Progress> {
        if b.len() < 20 || &b[8..16] != PMAGIC {
            return corrupt("fold progress: magic");
        }
        let n = b.len() - 4;
        if crc32c::crc32c(&b[..n]) != u32::from_le_bytes(b[n..].try_into().unwrap()) {
            return corrupt("fold progress: crc");
        }
        let mut d = Dec(&b[..n], 0);
        let old = d.u64()?;
        d.take(8)?;
        let height = d.u64()?;
        let st = d.u8()?;
        let (a, s) = (d.h()?, d.oh()?);
        let stage = match st {
            0 => Stage::Merge(a, s),
            1 => Stage::AcctsDone,
            2 => Stage::Complete,
            _ => return corrupt("fold progress: stage"),
        };
        let front = Bound { all: d.u8()? != 0, acct: d.h()?, sa: d.h()?, ss: d.h()?, n_acct: d.u64()?, n_frames: d.u64()? };
        let mut v = [0u64; 8];
        for x in v.iter_mut() {
            *x = d.u64()?;
        }
        let (sidx_crc, acrc_crc) = (d.u32()?, d.u32()?);
        let abuf = d.bytes()?;
        let last_acct = d.oh()?;
        let frame = d.bytes()?;
        let frame_first = d.ohh()?;
        let frame_acct = d.oh()?;
        let last_slot = d.ohh()?;
        let mut tops = Vec::new();
        for _ in 0..2 {
            let k = d.u32()? as usize;
            let mut t = Vec::with_capacity(k);
            for _ in 0..k {
                t.push(d.u64()?);
            }
            tops.push(t);
        }
        if d.1 != n {
            return corrupt("fold progress: trailing bytes");
        }
        let stop = tops.pop().unwrap();
        let atop = tops.pop().unwrap();
        let w = WState {
            acap: v[0],
            frames_bound: v[1],
            apos: v[2],
            n_accounts: v[3],
            n_frames: v[4],
            n_slots: v[5],
            sidx_len: v[6],
            n_acrc: v[7],
            sidx_crc,
            acrc_crc,
            abuf,
            last_acct,
            frame,
            frame_first,
            frame_acct,
            last_slot,
            atop,
            stop,
        };
        Ok(Progress { old, height, stage, front, w })
    }
}
