//! The fold: merges a frozen overlay into a new base (one sequential pass over the old
//! base), and writes the top file of the same height. Runs on a side thread.
//!
//! The merge writes the new base in key order, in pieces (`run`). After each piece is synced
//! its progress is recorded (MANIFEST v2, `frontier::Progress`), then the frontier moves (the
//! store's reads of keys below it go to the new file), then the old file's blocks below it are
//! punched after a delay. A crash resumes the fold from the last record (`Store::open`).

use crate::base::{AcctRec, Around, Base, Writer};
use crate::frontier::{Bound, Progress, Shared, Stage};
use crate::overlay::{AcctState, OvAcct, Overlay};
use crate::trie::CutTrie;
use crate::types::*;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct FoldIn {
    pub base: Arc<Base>,
    pub frozen: Arc<Overlay>,
    pub acct: Arc<CutTrie>,
    pub tries: HashMap<H256, Arc<CutTrie>>,
    pub height: u64,
    pub block_hash: H256,
    pub root: H256,
    pub five_fields: bool,
    pub network_id: u64,
    /// block time of the freeze block, recorded as the new base's time (None: unknown)
    pub time: Option<u64>,
}

/// Test hook: called with a point name at each step of a fold (crash tests copy the db
/// directory there).
#[derive(Clone, Default)]
pub struct Hook(pub Option<Arc<dyn Fn(&str) + Send + Sync>>);

impl std::fmt::Debug for Hook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hook({})", if self.0.is_some() { "set" } else { "none" })
    }
}

impl Hook {
    pub fn at(&self, p: &str) {
        if let Some(h) = &self.0 {
            h(p)
        }
    }
}

/// What a fold carried and freed: bytes of the new file kept in the page cache (their
/// sources were cached),
/// bytes of the old file punched, pieces recorded, the peak of (old file blocks + new file
/// blocks + sidecars) seen at the piece ends, and the time.
#[derive(Clone, Copy, Default, Debug)]
pub struct FoldCache {
    pub kept: u64,
    pub punched: u64,
    pub pieces: u64,
    pub peak_disk: u64,
    pub ms: f64,
}

/// A fold to run (fresh or resumed).
pub struct Run {
    pub inp: FoldIn,
    pub share: Arc<Shared>,
    /// where the merge continues
    pub stage: Stage,
    /// the committed base's height (the record names it)
    pub old: u64,
    pub path: PathBuf,
    pub top_path: PathBuf,
    pub dir: PathBuf,
    /// bytes per piece
    pub piece: u64,
    pub punch_delay: Duration,
    pub hook: Hook,
    /// the log's synced height: the first record waits for the freeze height (the replay
    /// of a resumed fold needs the log through it)
    pub durable: Arc<AtomicU64>,
    /// the settled height (`Store::settle`): the old base is punched only once the freeze
    /// height is settled, so the old base stays whole while the new base's root is unchecked
    pub settled: Arc<AtomicU64>,
}

struct Ctx<'a> {
    r: &'a Run,
    pfd: Option<File>,
    /// (due, account table end, frames) to punch in the old file
    due: VecDeque<(Instant, u64, u64)>,
    fc: FoldCache,
    mark: u64,
}

fn blocks(p: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).map(|m| m.blocks() * 512).unwrap_or(0)
}

impl Ctx<'_> {
    /// Ends a piece at the merge's next key `next` (not yet handed to the writer).
    fn piece(&mut self, w: &mut Writer, stage: Stage, next: (H256, H256)) -> Result<()> {
        self.r.hook.at("mid piece");
        let (af, sf, n_acct, n_frames) = w.cut_piece(next)?;
        let b = Bound { all: false, acct: af, sa: sf.0, ss: sf.1, n_acct, n_frames };
        let (ae, fe) = self.r.inp.base.punch_limits(&b.acct, &b.sa, &b.ss);
        self.record(w, stage, b, (ae, fe))
    }

    /// The piece synced, recorded, published, its punch scheduled.
    fn record(&mut self, w: &mut Writer, stage: Stage, b: Bound, punch: (u64, u64)) -> Result<()> {
        let r = self.r;
        w.sync_piece()?;
        r.hook.at("piece synced");
        while r.durable.load(Ordering::Acquire) < r.inp.height {
            std::thread::sleep(Duration::from_millis(1));
        }
        let p = Progress { old: r.old, height: r.inp.height, stage, front: b, w: w.state(r.share.new.frames_bound) };
        crate::store::write_progress(&r.dir, &p)?;
        r.hook.at("progress written");
        r.share.publish(b);
        self.fc.pieces += 1;
        self.due.push_back((Instant::now() + r.punch_delay, punch.0, punch.1));
        self.punch_due(false)?;
        self.mark = w.written();
        Ok(())
    }

    /// Punches the scheduled ranges that are due (all: every one, now).
    fn punch_due(&mut self, all: bool) -> Result<()> {
        let now = Instant::now();
        let settled = self.r.settled.load(Ordering::Acquire) >= self.r.inp.height;
        while settled && self.due.front().is_some_and(|d| all || d.0 <= now) {
            let (_, a, f) = self.due.pop_front().unwrap();
            let old = &self.r.inp.base;
            let Some(fd) = &self.pfd else {
                old.mark_gone(a, f);
                continue;
            };
            match old.punch(fd, a, f) {
                Ok(n) => self.fc.punched += n,
                Err(e) => {
                    // a filesystem without hole punching (9p): the fold goes on, at 2x disk
                    println!("FOLD PUNCH unsupported on {}: {e}; the old base keeps its blocks until the commit", old.path().display());
                    self.pfd = None;
                }
            }
            self.r.hook.at("punched");
        }
        let (sp, ap) = crate::base::sidecars(&self.r.path);
        let d = blocks(old_path(self.r)) + blocks(&self.r.path) + blocks(&sp) + blocks(&ap);
        self.fc.peak_disk = self.fc.peak_disk.max(d);
        Ok(())
    }

    fn due_piece(&self, w: &Writer) -> bool {
        w.written() >= self.mark + self.r.piece
    }
}

fn old_path(r: &Run) -> &std::path::Path {
    r.inp.base.path()
}

/// Runs a fold to its end: the merge from `r.stage`, codes, the index, the top file. Returns
/// the new base.
pub fn run(r: Run, mut w: Writer) -> Result<(Base, FoldCache)> {
    let t = Instant::now();
    let pfd = File::options().write(true).open(old_path(&r)).ok();
    let mut cx = Ctx { r: &r, pfd, due: VecDeque::new(), fc: FoldCache::default(), mark: w.written() };
    // the new base's time, durable before the first progress record (so before any MANIFEST
    // names this fold or its base); a resumed fold read it back and writes the same bytes
    if let Some(t) = r.inp.time {
        crate::store::write_base_time(&r.dir, r.inp.height, t)?;
        r.hook.at("base time written");
    }
    r.hook.at("before first piece");
    if let Stage::Merge(..) = r.stage {
        let w0 = w.written();
        merge_accounts(&mut cx, &mut w)?;
        let (_, _, n_acct, n_frames) = w.accounts_done()?;
        // the end phase (codes, frame index copy) writes at half the merge's rate: at full
        // disk speed it doubled the block path's read latency, and at the merge's own rate
        // a fault still took 1.74 ms instead of 0.85 (sin, 2026-12-01)
        // (a small merge's rate is its fixed costs, not the disk: no pace under 1 GB)
        if w.written() - w0 >= 1 << 30 {
            w.set_pace((w.written() - w0) as f64 / t.elapsed().as_secs_f64() / 2.0);
        }
        let (ae, fe) = r.inp.base.punch_all();
        cx.record(&mut w, Stage::AcctsDone, Bound { all: true, acct: [0xff; 32], sa: [0xff; 32], ss: [0xff; 32], n_acct, n_frames }, (ae, fe))?;
    }
    let tc = Instant::now();
    codes(&r.inp, &mut w, &mut cx)?;
    println!("FOLD codes: {} codes in {:.0} ms, written in place", r.inp.base.h.n_codes, tc.elapsed().as_secs_f64() * 1e3);
    cx.fc.kept = w.kept();
    let i = &r.inp;
    w.finish(i.five_fields, i.network_id, i.height, i.block_hash, i.root)?;
    crate::top::write(&r.top_path, i.height, &i.root, &i.acct, &i.tries)?;
    r.hook.at("finished");
    // codes and the index are written: the rest of the old file goes at once (the old base
    // still serves codes, which are never punched)
    cx.punch_due(true)?;
    if cx.due.is_empty() {
        // everything punched (so the freeze height is settled): a crash from here commits
        // the new base at the next open instead of redoing codes and index
        let p = Progress { old: r.old, height: i.height, stage: Stage::Complete, front: *r.share.bound(), w: Default::default() };
        crate::store::write_progress(&r.dir, &p)?;
        r.hook.at("complete");
        let (sp, ap) = crate::base::sidecars(&r.path);
        let _ = std::fs::remove_file(sp);
        let _ = std::fs::remove_file(ap);
    }
    let nb = Base::open(&r.path)?;
    let mut fc = cx.fc;
    fc.ms = t.elapsed().as_secs_f64() * 1e3;
    Ok((nb, fc))
}

/// The account and slot part of the merge, from `r.stage` (Merge).
fn merge_accounts(cx: &mut Ctx, w: &mut Writer) -> Result<()> {
    let i = &cx.r.inp;
    let b = &*i.base;
    let o = &*i.frozen;
    let Stage::Merge(k0, s0) = cx.r.stage.clone() else { return Ok(()) };
    let mut bi = b.acct_lower_bound(&k0)?;
    let mut cur = b.slot_cursor_at(&k0, &s0.unwrap_or([0; 32]))?;
    // the old base's pages this pass reads that were not cached are dropped again
    let mut wa = Around::default();
    let mut ov = if let Some(s) = s0 {
        // resumed inside account k0 (already handed over): the rest of its slots
        if bi < b.h.n_accounts && b.acct_at(bi)?.hash == k0 {
            bi += 1;
        }
        let x = o.accts.get(&k0);
        slots(cx, w, &mut cur, &k0, x, Some(s))?;
        o.accts.range((std::ops::Bound::Excluded(k0), std::ops::Bound::Unbounded)).peekable()
    } else {
        o.accts.range(k0..).peekable()
    };
    loop {
        let (br, st) = if bi < b.h.n_accounts {
            let (off, len) = b.acct_span(bi);
            b.around(&mut wa, off, len);
            (Some(b.acct_at(bi)?), b.was_resident(&wa, off, len))
        } else {
            (None, false)
        };
        let ok = ov.peek().map(|(k, _)| **k);
        let k = match (br.as_ref().map(|r| r.hash), ok) {
            (None, None) => break,
            (Some(x), None) => x,
            (None, Some(y)) => y,
            (Some(x), Some(y)) => x.min(y),
        };
        if cx.due_piece(w) {
            cx.piece(w, Stage::Merge(k, None), (k, [0; 32]))?;
        }
        let r: Option<AcctRec> = br.filter(|r| r.hash == k);
        let res = r.is_some() && st;
        if r.is_some() {
            bi += 1;
        }
        let x = if ok == Some(k) { ov.next().map(|(_, x)| x) } else { None };
        let acct = match x.map(|x| x.state) {
            Some(AcctState::Set(a)) => Some(a),
            Some(AcctState::Deleted) => None,
            _ => r.map(|r| r.acct),
        };
        // base slots of accounts before k are orphans of deleted accounts: skip
        while let Some(e) = cur.peek()? {
            if e.0 < k {
                cur.advance();
            } else {
                break;
            }
        }
        let wiped = x.is_some_and(|x| x.wiped);
        let Some(acct) = acct else {
            // deleted (or never existing): its base slots go
            while cur.peek()?.is_some_and(|e| e.0 == k) {
                cur.advance();
            }
            continue;
        };
        let sroot = match x.and_then(|x| x.sroot) {
            Some((r, _)) => r,
            None if wiped => EMPTY_ROOT,
            None => r.map(|r| r.storage_root).unwrap_or(EMPTY_ROOT),
        };
        w.add_account_res(&AcctRec { hash: k, acct, storage_root: sroot }, res)?;
        slots(cx, w, &mut cur, &k, x, None)?;
    }
    b.around_end(&mut wa);
    Ok(())
}

/// The slots of account k (already handed to the writer), from slot `from` on: its base
/// slots and its overlay slots, both sorted, merged as two streams and written as they come
/// (an account may hold over 150 million slots on mainnet: nothing of one account is
/// collected); the overlay wins on equal keys, a zero value is a delete, a wipe drops the
/// base slots. A piece may end between two slots.
fn slots(cx: &mut Ctx, w: &mut Writer, cur: &mut crate::base::SlotCursor, k: &H256, x: Option<&OvAcct>, from: Option<H256>) -> Result<()> {
    let wiped = x.is_some_and(|x| x.wiped);
    let lo = from.unwrap_or([0; 32]);
    let mut os = x.map(|x| x.slots.range(lo..)).into_iter().flatten().peekable();
    loop {
        let be = match cur.peek()? {
            Some(e) if e.0 == *k => Some((e.1, e.2)),
            _ => None,
        };
        if wiped && be.is_some() {
            cur.advance();
            continue;
        }
        if cx.due_piece(w) {
            let next = match (be.map(|b| b.0), os.peek().map(|(s, _)| **s)) {
                (None, None) => None,
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (Some(a), Some(b)) => Some(a.min(b)),
            };
            if let Some(s) = next {
                cx.piece(w, Stage::Merge(*k, Some(s)), (*k, s))?;
            }
        }
        let st = cur.resident();
        let (sk, sv, st) = match (be, os.peek()) {
            (None, None) => break,
            (Some(b), None) => {
                cur.advance();
                (b.0, b.1, st)
            }
            (None, Some((ok, ov))) => {
                let e = (**ok, **ov, false);
                os.next();
                e
            }
            (Some(b), Some((ok, ov))) => {
                if b.0 < **ok {
                    cur.advance();
                    (b.0, b.1, st)
                } else {
                    let s = if b.0 == **ok {
                        cur.advance();
                        st
                    } else {
                        false
                    };
                    let e = (**ok, **ov, s);
                    os.next();
                    e
                }
            }
        };
        if sv != [0; 32] {
            w.add_slot_res(k, &sk, &sv, st)?;
        }
    }
    Ok(())
}

/// Codes: the base's and the overlay's, by hash.
fn codes(i: &FoldIn, w: &mut Writer, cx: &mut Ctx) -> Result<()> {
    let b = &*i.base;
    let mut oc: Vec<(&H256, &Arc<[u8]>)> = i.frozen.codes.iter().collect();
    oc.sort_by_key(|x| *x.0);
    let mut j = 0;
    let mut wc = Around::default();
    for ci in 0..b.h.n_codes {
        let (off, len) = b.code_span(ci);
        b.around(&mut wc, off, len);
        let res = b.was_resident(&wc, off, len);
        let (h, c) = b.code_at(ci)?;
        while j < oc.len() && *oc[j].0 < h {
            w.add_code(oc[j].0, oc[j].1)?;
            j += 1;
        }
        if j < oc.len() && *oc[j].0 == h {
            j += 1;
        }
        w.add_code_res(&h, c, res)?;
        if ci % 4096 == 0 {
            cx.punch_due(false)?;
        }
    }
    b.around_end(&mut wc);
    for (h, c) in &oc[j..] {
        w.add_code(h, c)?;
    }
    Ok(())
}
