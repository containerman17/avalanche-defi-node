//! The flat sorted base: one immutable file, read through mmap.
//!
//! ```text
//! [header 4096][account table: cap x 137 B, 4 KiB aligned][storage frames: 4 KiB each]
//! [code bytes][storage frame index][code index][account chunk crcs][account top index]
//! [storage top index]
//! ```
//! Account record (137 B): hash 32 | nonce u64 LE | balance 32 BE | code_hash 32 | storage_root 32 | flags u8.
//! Storage frame: entries `0x01 acct32` (account marker; every frame starts with one) and
//! `0x02 slot32 vlen u8 value`, then zero padding. Frame index entry (72 B): first acct 32 |
//! first slot 32 | crc32c u32 | used u32. Code index entry (48 B): hash 32 | off u64 | len u32 | crc32c u32.
//! Every frame, account chunk and code is checked against its crc32c on first touch; the
//! header and the index regions are checked at open. A failed check is an error, never data.

use crate::types::*;
use memmap2::Mmap;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const MAGIC: &[u8; 8] = b"DNBASE01";
pub const HDR: usize = 4096;
pub const FRAME: usize = 4096;
pub const CHUNK: usize = 4096;
pub const AREC: usize = 137;
const SIDX: usize = 72;
/// Writer: frame index bytes kept in memory before they go to the temp file
const SIDX_BUF: usize = 1 << 20;
const CIDX: usize = 48;
const TOPN: usize = 65537;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AcctRec {
    pub hash: H256,
    pub acct: Account,
    pub storage_root: H256,
}

impl AcctRec {
    pub fn encode(&self, b: &mut [u8]) {
        b[..32].copy_from_slice(&self.hash);
        b[32..40].copy_from_slice(&self.acct.nonce.to_le_bytes());
        b[40..72].copy_from_slice(&self.acct.balance);
        b[72..104].copy_from_slice(&self.acct.code_hash);
        b[104..136].copy_from_slice(&self.storage_root);
        b[136] = self.acct.multicoin as u8;
    }
    pub fn decode(b: &[u8]) -> AcctRec {
        AcctRec {
            hash: b[..32].try_into().unwrap(),
            acct: Account {
                nonce: u64::from_le_bytes(b[32..40].try_into().unwrap()),
                balance: b[40..72].try_into().unwrap(),
                code_hash: b[72..104].try_into().unwrap(),
                multicoin: b[136] & 1 != 0,
            },
            storage_root: b[104..136].try_into().unwrap(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub five_fields: bool,
    pub network_id: u64,
    pub height: u64,
    pub block_hash: H256,
    pub state_root: H256,
    pub n_accounts: u64,
    pub n_frames: u64,
    pub n_slots: u64,
    pub n_codes: u64,
    pub acct_off: u64,
    pub stor_off: u64,
    pub code_off: u64,
    pub code_len: u64,
    pub sidx_off: u64,
    pub cidx_off: u64,
    pub acrc_off: u64,
    pub atop_off: u64,
    pub stop_off: u64,
    pub end: u64,
    pub idx_crc: u32,
}

fn put(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn get(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

impl Header {
    fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; HDR];
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&1u32.to_le_bytes());
        b[12..16].copy_from_slice(&(self.five_fields as u32).to_le_bytes());
        put(&mut b, 16, self.network_id);
        put(&mut b, 24, self.height);
        b[32..64].copy_from_slice(&self.block_hash);
        b[64..96].copy_from_slice(&self.state_root);
        let f = [
            self.n_accounts, self.n_frames, self.n_slots, self.n_codes, self.acct_off, self.stor_off,
            self.code_off, self.code_len, self.sidx_off, self.cidx_off, self.acrc_off, self.atop_off,
            self.stop_off, self.end,
        ];
        for (i, v) in f.iter().enumerate() {
            put(&mut b, 96 + 8 * i, *v);
        }
        b[208..212].copy_from_slice(&self.idx_crc.to_le_bytes());
        let c = crc32c::crc32c(&b[..212]);
        b[212..216].copy_from_slice(&c.to_le_bytes());
        b
    }
    /// The header of a base file (its first HDR bytes), without opening the base.
    pub fn read(path: &Path) -> Result<Header> {
        use std::io::Read;
        let mut b = vec![0u8; HDR];
        File::open(path)?.read_exact(&mut b)?;
        Header::decode(&b)
    }

    fn decode(b: &[u8]) -> Result<Header> {
        if b.len() < HDR || &b[..8] != MAGIC {
            return corrupt("base: bad magic");
        }
        if crc32c::crc32c(&b[..212]) != u32::from_le_bytes(b[212..216].try_into().unwrap()) {
            return corrupt("base: header crc");
        }
        if u32::from_le_bytes(b[8..12].try_into().unwrap()) != 1 {
            return corrupt("base: version");
        }
        let g = |i: usize| get(b, 96 + 8 * i);
        Ok(Header {
            five_fields: b[12] & 1 != 0,
            network_id: get(b, 16),
            height: get(b, 24),
            block_hash: b[32..64].try_into().unwrap(),
            state_root: b[64..96].try_into().unwrap(),
            n_accounts: g(0),
            n_frames: g(1),
            n_slots: g(2),
            n_codes: g(3),
            acct_off: g(4),
            stor_off: g(5),
            code_off: g(6),
            code_len: g(7),
            sidx_off: g(8),
            cidx_off: g(9),
            acrc_off: g(10),
            atop_off: g(11),
            stop_off: g(12),
            end: g(13),
            idx_crc: u32::from_le_bytes(b[208..212].try_into().unwrap()),
        })
    }
}

/// Streaming writer. Accounts, slots and codes are each added in ascending order; slots may
/// be added interleaved with accounts.
///
/// A fold's writer (`create_fold`, `resume`) also serves the moving frontier
/// (`crate::frontier`): the top tables and chunk crcs go to the shared `Partial` as they are
/// made, the frame index goes to a named sidecar file (`<base>.sidx`, read through a mapping
/// by the readers) and the chunk crcs to `<base>.acrc`, so a crash can resume the writer from
/// its recorded state (`WState`) with byte-identical output.
pub struct Writer {
    f: File,
    path: PathBuf,
    h: Header,
    acap: u64,
    abuf: Vec<u8>,
    /// per buffered account chunk: a source page of it was in the page cache (fold writers)
    abuf_res: Vec<bool>,
    apos: u64, // bytes of the account table written
    acrc: Vec<u32>,
    atop: Vec<u64>,
    /// atop[..atop_fill] are final (first ordinal with prefix >= t); the rest unset
    atop_fill: usize,
    last_acct: Option<H256>,
    /// (ordinal, hash) of the added accounts whose record is not wholly on disk
    recent: std::collections::VecDeque<(u64, H256)>,
    frame: Vec<u8>,
    frame_first: Option<(H256, H256)>,
    frame_acct: Option<H256>,
    /// a source page of the open frame's entries was in the page cache
    frame_res: bool,
    /// storage frame index: 72 B per frame (about 1 GB for a 60 GB base), so it goes to a
    /// temp file in steps of SIDX_BUF bytes and is copied at finish
    sidx: Vec<u8>,
    sidx_tmp: Option<File>,
    sidx_len: u64,
    /// crc32c of the frame index bytes flushed to the temp file
    sidx_crc: u32,
    stop: Vec<u64>,
    stop_fill: usize,
    last_slot: Option<(H256, H256)>,
    codes: Vec<u8>, // code index
    code_pos: u64,
    code_tmp: Option<File>,
    last_code: Option<H256>,
    /// a fold writer's codes go straight to their place (the frames are final before the
    /// first code): the code region's offset, set at the first code
    code_at: Option<u64>,
    /// the end phase's byte rate cap (codes and frame index copy): see `set_pace`
    pace: Option<Pace>,
    adrop: Dropper,
    fdrop: Dropper,
    cdrop: Dropper,
    sdrop: Dropper,
    fold: Option<FoldW>,
}

/// A fold writer's frontier part.
struct FoldW {
    share: std::sync::Arc<crate::frontier::Partial>,
    /// `<base>.acrc`: the crcs of the account chunks on disk, appended at each piece
    acrc_f: File,
    acrc_on_disk: u64,
    acrc_crc: u32,
    /// the written pages whose sources were in the page cache before the merge read them
    /// stay cached (false: none kept)
    keep: bool,
    kept: u64,
}

/// A fold writer's state at a piece boundary (everything not yet in the file or the
/// sidecars), recorded in the fold progress (MANIFEST v2). `Writer::resume` continues from it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WState {
    pub acap: u64,
    pub frames_bound: u64,
    pub apos: u64,
    pub n_accounts: u64,
    /// the account table bytes after apos (less than one chunk after a piece)
    pub abuf: Vec<u8>,
    pub last_acct: Option<H256>,
    pub n_frames: u64,
    pub frame: Vec<u8>,
    pub frame_first: Option<(H256, H256)>,
    pub frame_acct: Option<H256>,
    pub n_slots: u64,
    pub last_slot: Option<(H256, H256)>,
    pub sidx_len: u64,
    pub sidx_crc: u32,
    pub n_acrc: u64,
    pub acrc_crc: u32,
    pub atop: Vec<u64>,
    pub stop: Vec<u64>,
}

/// The sidecar paths of a fold's new base.
pub fn sidecars(path: &Path) -> (PathBuf, PathBuf) {
    let mut s = path.as_os_str().to_owned();
    s.push(".sidx");
    let mut a = path.as_os_str().to_owned();
    a.push(".acrc");
    (PathBuf::from(s), PathBuf::from(a))
}

fn unlinked_tmp(path: &Path, ext: &str) -> Result<File> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(ext);
    let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&tmp)?;
    let _ = std::fs::remove_file(&tmp); // unlinked: lives until dropped
    Ok(f)
}

impl Writer {
    /// `acct_cap` bounds the number of accounts (the table is reserved up front).
    pub fn create(path: &Path, acct_cap: u64) -> Result<Writer> {
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path)?;
        let sidx_tmp = unlinked_tmp(path, ".sidx")?;
        Ok(Writer::new(f, path, acct_cap, sidx_tmp, None))
    }

    fn new(f: File, path: &Path, acct_cap: u64, sidx_tmp: File, fold: Option<FoldW>) -> Writer {
        let tbl = (acct_cap * AREC as u64).div_ceil(CHUNK as u64) * CHUNK as u64;
        let h = Header { acct_off: HDR as u64, stor_off: HDR as u64 + tbl, ..Default::default() };
        Writer {
            f,
            path: path.to_path_buf(),
            h,
            acap: acct_cap,
            abuf: Vec::with_capacity(CHUNK * 64),
            abuf_res: Vec::new(),
            apos: 0,
            acrc: Vec::new(),
            atop: vec![u64::MAX; TOPN],
            atop_fill: 0,
            last_acct: None,
            recent: Default::default(),
            frame: Vec::with_capacity(FRAME),
            frame_first: None,
            frame_acct: None,
            frame_res: false,
            sidx: Vec::with_capacity(SIDX_BUF),
            sidx_tmp: Some(sidx_tmp),
            sidx_len: 0,
            sidx_crc: 0,
            stop: vec![u64::MAX; TOPN],
            stop_fill: 0,
            last_slot: None,
            codes: Vec::new(),
            code_pos: 0,
            code_tmp: None,
            last_code: None,
            code_at: None,
            pace: None,
            adrop: Dropper::default(),
            fdrop: Dropper::default(),
            cdrop: Dropper::default(),
            sdrop: Dropper::default(),
            fold,
        }
    }

    /// A fold's writer: the new base at `path` with named sidecars, its progress shared with
    /// the readers through `share`.
    pub fn create_fold(path: &Path, acct_cap: u64, share: std::sync::Arc<crate::frontier::Partial>, keep: bool) -> Result<Writer> {
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path)?;
        let (sp, ap) = sidecars(path);
        let sidx_tmp = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&sp)?;
        let acrc_f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&ap)?;
        let fw = FoldW { share, acrc_f, acrc_on_disk: 0, acrc_crc: 0, keep, kept: 0 };
        Ok(Writer::new(f, path, acct_cap, sidx_tmp, Some(fw)))
    }

    /// A fold's writer continued from a recorded state: the file and the sidecars keep what
    /// the state says is on disk (sidecars cut to their recorded length and checked against
    /// their recorded crcs), the shared tables are filled again.
    pub fn resume(path: &Path, st: &WState, share: std::sync::Arc<crate::frontier::Partial>, keep: bool) -> Result<Writer> {
        let f = OpenOptions::new().read(true).write(true).open(path)?;
        let (sp, ap) = sidecars(path);
        let sidx_tmp = OpenOptions::new().read(true).write(true).open(&sp)?;
        let acrc_f = OpenOptions::new().read(true).write(true).open(&ap)?;
        let check = |g: &File, len: u64, want: u32, what: &str| -> Result<Vec<u8>> {
            if g.metadata()?.len() < len {
                return corrupt(format!("fold resume: {what} sidecar shorter than recorded"));
            }
            g.set_len(len)?;
            let mut b = vec![0u8; len as usize];
            g.read_exact_at(&mut b, 0)?;
            if crc32c::crc32c(&b) != want {
                return corrupt(format!("fold resume: {what} sidecar crc"));
            }
            Ok(b)
        };
        // (the check reads the sidecar: it stays cached, as a running fold keeps it)
        check(&sidx_tmp, st.sidx_len, st.sidx_crc, "frame index")?;
        let ab = check(&acrc_f, st.n_acrc * 4, st.acrc_crc, "chunk crc")?;
        if st.sidx_len != st.n_frames * SIDX as u64 || st.n_acrc * CHUNK as u64 != st.apos || st.atop.len() != TOPN || st.stop.len() != TOPN {
            return corrupt("fold resume: writer state does not add up");
        }
        let acrc: Vec<u32> = ab.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        for (c, v) in acrc.iter().enumerate() {
            share.acrc[c].store(*v, Ordering::Relaxed);
        }
        let fw = FoldW { share: share.clone(), acrc_f, acrc_on_disk: st.n_acrc, acrc_crc: st.acrc_crc, keep, kept: 0 };
        let mut w = Writer::new(f, path, st.acap, sidx_tmp, Some(fw));
        w.apos = st.apos;
        w.abuf = st.abuf.clone();
        w.abuf_res = vec![false; w.abuf.len().div_ceil(CHUNK)];
        w.h.n_accounts = st.n_accounts;
        w.last_acct = st.last_acct;
        w.acrc = acrc;
        w.h.n_frames = st.n_frames;
        w.frame = st.frame.clone();
        w.frame_first = st.frame_first;
        w.frame_acct = st.frame_acct;
        w.h.n_slots = st.n_slots;
        w.last_slot = st.last_slot;
        w.sidx_len = st.sidx_len;
        w.sidx_crc = st.sidx_crc;
        w.atop = st.atop.clone();
        w.stop = st.stop.clone();
        w.atop_fill = w.atop.iter().position(|&x| x == u64::MAX).unwrap_or(TOPN);
        w.stop_fill = w.stop.iter().position(|&x| x == u64::MAX).unwrap_or(TOPN);
        for (t, v) in w.atop.iter().enumerate().take(w.atop_fill) {
            share.atop[t].store(*v, Ordering::Relaxed);
        }
        for (t, v) in w.stop.iter().enumerate().take(w.stop_fill) {
            share.stop[t].store(*v, Ordering::Relaxed);
        }
        // the records in abuf (the frontier needs their hashes): the first starts at or
        // before apos
        let first = st.apos / AREC as u64;
        let base = first * AREC as u64;
        let mut tail = vec![0u8; (st.apos - base) as usize];
        w.f.read_exact_at(&mut tail, HDR as u64 + base)?;
        tail.extend_from_slice(&w.abuf);
        let mut i = first;
        while (i - first) as usize * AREC + 32 <= tail.len() && i < w.h.n_accounts {
            let o = (i - first) as usize * AREC;
            w.recent.push_back((i, tail[o..o + 32].try_into().unwrap()));
            i += 1;
        }
        Ok(w)
    }

    /// The state to record at a piece boundary (after `cut_piece`).
    pub fn state(&self, frames_bound: u64) -> WState {
        let fw = self.fold.as_ref().expect("fold writer");
        WState {
            acap: self.acap,
            frames_bound,
            apos: self.apos,
            n_accounts: self.h.n_accounts,
            abuf: self.abuf.clone(),
            last_acct: self.last_acct,
            n_frames: self.h.n_frames,
            frame: self.frame.clone(),
            frame_first: self.frame_first,
            frame_acct: self.frame_acct,
            n_slots: self.h.n_slots,
            last_slot: self.last_slot,
            sidx_len: self.sidx_len,
            sidx_crc: self.sidx_crc,
            n_acrc: fw.acrc_on_disk,
            acrc_crc: fw.acrc_crc,
            atop: self.atop.clone(),
            stop: self.stop.clone(),
        }
    }

    /// Bytes of the account table and the storage frames written so far.
    /// Caps the end phase (codes, frame index copy) at `bytes_per_s` of writes: a fold passes
    /// its merge's own rate, so the end does not hit the disk harder than the merge did.
    pub fn set_pace(&mut self, bytes_per_s: f64) {
        if bytes_per_s.is_finite() && bytes_per_s > 0.0 {
            self.pace = Some(Pace { rate: bytes_per_s, due: None });
        }
    }

    pub fn written(&self) -> u64 {
        self.apos + self.h.n_frames * FRAME as u64
    }

    /// Bytes of the new file kept in the page cache as hot (fold writers).
    pub fn kept(&self) -> u64 {
        self.fold.as_ref().map_or(0, |f| f.kept)
    }

    /// Ends a piece: whole account chunks and the frame index entries go to disk (not
    /// synced), the chunk crcs to their sidecar. `next` is the first key the merge has not
    /// handed over. Returns the frontier (every account below `.0` and every slot below `.1`
    /// is in the file) and the account records and frames wholly on disk.
    pub fn cut_piece(&mut self, next: (H256, H256)) -> Result<(H256, (H256, H256), u64, u64)> {
        self.flush_accounts(false)?;
        self.flush_sidx()?;
        let n_on = (self.apos / AREC as u64).min(self.h.n_accounts);
        let fw = self.fold.as_mut().expect("fold writer");
        let n = self.acrc.len() as u64;
        if n > fw.acrc_on_disk {
            let mut b = Vec::with_capacity(((n - fw.acrc_on_disk) * 4) as usize);
            for c in &self.acrc[fw.acrc_on_disk as usize..] {
                b.extend_from_slice(&c.to_le_bytes());
            }
            fw.acrc_f.write_all_at(&b, fw.acrc_on_disk * 4)?;
            fw.acrc_crc = crc32c::crc32c_append(fw.acrc_crc, &b);
            fw.acrc_on_disk = n;
        }
        // accounts: below the first record not wholly on disk, and below next's account (at a
        // cut inside an account, that account's record is the last one handed over)
        let acct = match self.recent.front() {
            Some(&(i, k)) => {
                debug_assert_eq!(i, n_on);
                k.min(next.0)
            }
            None => next.0,
        };
        // slots: below the open frame and below next
        let slot = match self.frame_first {
            Some(ff) => ff.min(next),
            None => next,
        };
        Ok((acct, slot, n_on, self.h.n_frames))
    }

    /// Syncs the file and the sidecars (fdatasync): what `cut_piece` reported is durable.
    pub fn sync_piece(&self) -> Result<()> {
        self.f.sync_data()?;
        if let Some(t) = &self.sidx_tmp {
            t.sync_data()?;
        }
        if let Some(fw) = &self.fold {
            fw.acrc_f.sync_data()?;
        }
        Ok(())
    }

    /// The end of the account and slot part of a fold: the last account chunk and frame are
    /// written (as `finish` would), so the whole account table and every frame are on disk.
    pub fn accounts_done(&mut self) -> Result<(H256, (H256, H256), u64, u64)> {
        self.flush_accounts(true)?;
        self.flush_frame()?;
        self.cut_piece(([0xff; 32], [0xff; 32]))
    }

    pub fn add_account(&mut self, r: &AcctRec) -> Result<()> {
        self.add_account_res(r, false)
    }

    /// `add_account` for a fold writer; `res`: one of the old base pages the record came
    /// from was in the page cache before the merge read it.
    pub fn add_account_res(&mut self, r: &AcctRec, res: bool) -> Result<()> {
        if self.last_acct.is_some_and(|l| l >= r.hash) {
            return Err(Error::Invalid("base: accounts not ascending".into()));
        }
        if self.h.n_accounts >= self.acap {
            return Err(Error::Invalid("base: account capacity".into()));
        }
        let t = u16::from_be_bytes([r.hash[0], r.hash[1]]) as usize;
        while self.atop_fill <= t {
            self.atop[self.atop_fill] = self.h.n_accounts;
            if let Some(fw) = &self.fold {
                fw.share.atop[self.atop_fill].store(self.h.n_accounts, Ordering::Relaxed);
            }
            self.atop_fill += 1;
        }
        let s = self.abuf.len();
        self.abuf.resize(s + AREC, 0);
        r.acct_encode_into(&mut self.abuf[s..]);
        if self.fold.is_some() {
            self.abuf_res.resize(self.abuf.len().div_ceil(CHUNK), false);
            for c in s / CHUNK..=(s + AREC - 1) / CHUNK {
                self.abuf_res[c] |= res;
            }
            self.recent.push_back((self.h.n_accounts, r.hash));
        }
        self.h.n_accounts += 1;
        self.last_acct = Some(r.hash);
        if self.abuf.len() >= CHUNK * 64 {
            self.flush_accounts(false)?;
        }
        Ok(())
    }

    fn flush_accounts(&mut self, last: bool) -> Result<()> {
        let n = if last { self.abuf.len().div_ceil(CHUNK) * CHUNK } else { self.abuf.len() / CHUNK * CHUNK };
        if n == 0 {
            return Ok(());
        }
        self.abuf.resize(self.abuf.len().max(n), 0);
        let c0 = self.acrc.len();
        for c in self.abuf[..n].chunks(CHUNK) {
            self.acrc.push(crc32c::crc32c(c));
        }
        self.f.write_all_at(&self.abuf[..n], self.h.acct_off + self.apos)?;
        if let Some(fw) = self.fold.as_mut() {
            for (j, c) in self.acrc[c0..].iter().enumerate() {
                fw.share.acrc[c0 + j].store(*c, Ordering::Relaxed);
            }
            for j in 0..n / CHUNK {
                if fw.keep && self.abuf_res.get(j).copied().unwrap_or(false) {
                    let off = self.h.acct_off + self.apos + (j * CHUNK) as u64;
                    self.adrop.keep(off, CHUNK as u64);
                    fw.kept += CHUNK as u64;
                }
            }
            self.abuf_res.drain(..(n / CHUNK).min(self.abuf_res.len()));
        }
        self.adrop.wrote(&self.f, self.h.acct_off + self.apos, n);
        self.apos += n as u64;
        self.abuf.drain(..n);
        let on = self.apos / AREC as u64;
        while self.recent.front().is_some_and(|x| x.0 < on) {
            self.recent.pop_front();
        }
        Ok(())
    }

    pub fn add_slot(&mut self, acct: &H256, slot: &H256, v: &H256) -> Result<()> {
        self.add_slot_res(acct, slot, v, false)
    }

    /// `add_slot` for a fold writer; `res`: the old frame the entry came from was in the page
    /// cache before the merge read it. A new frame is kept when any of its entries' old
    /// frames was (frames are repacked, so the mapping is by entry, that is by key range).
    pub fn add_slot_res(&mut self, acct: &H256, slot: &H256, v: &H256, res: bool) -> Result<()> {
        if self.last_slot.is_some_and(|(a, s)| (a, s) >= (*acct, *slot)) {
            return Err(Error::Invalid("base: slots not ascending".into()));
        }
        let val = trim(v);
        if val.is_empty() {
            return Err(Error::Invalid("base: zero slot".into()));
        }
        let need = 1 + 32 + 1 + val.len();
        let marker = self.frame_acct != Some(*acct);
        if self.frame.len() + need + if marker { 33 } else { 0 } > FRAME {
            self.flush_frame()?;
        }
        if self.frame.is_empty() {
            self.frame_first = Some((*acct, *slot));
            let t = u16::from_be_bytes([acct[0], acct[1]]) as usize;
            while self.stop_fill <= t {
                self.stop[self.stop_fill] = self.h.n_frames;
                if let Some(fw) = &self.fold {
                    fw.share.stop[self.stop_fill].store(self.h.n_frames, Ordering::Relaxed);
                }
                self.stop_fill += 1;
            }
        }
        if self.frame_acct != Some(*acct) || self.frame.is_empty() {
            self.frame.push(1);
            self.frame.extend_from_slice(acct);
            self.frame_acct = Some(*acct);
        }
        self.frame.push(2);
        self.frame.extend_from_slice(slot);
        self.frame.push(val.len() as u8);
        self.frame.extend_from_slice(val);
        self.frame_res |= res;
        self.h.n_slots += 1;
        self.last_slot = Some((*acct, *slot));
        Ok(())
    }

    fn flush_frame(&mut self) -> Result<()> {
        if self.frame.is_empty() {
            return Ok(());
        }
        let used = self.frame.len() as u32;
        self.frame.resize(FRAME, 0);
        let crc = crc32c::crc32c(&self.frame);
        let (a, s) = self.frame_first.unwrap();
        self.sidx.extend_from_slice(&a);
        self.sidx.extend_from_slice(&s);
        self.sidx.extend_from_slice(&crc.to_le_bytes());
        self.sidx.extend_from_slice(&used.to_le_bytes());
        if self.sidx.len() >= SIDX_BUF {
            self.flush_sidx()?;
        }
        let off = self.h.stor_off + self.h.n_frames * FRAME as u64;
        self.f.write_all_at(&self.frame, off)?;
        if let Some(fw) = self.fold.as_mut() {
            if fw.keep && self.frame_res {
                self.fdrop.keep(off, FRAME as u64);
                fw.kept += FRAME as u64;
            }
        }
        self.fdrop.wrote(&self.f, off, FRAME);
        self.h.n_frames += 1;
        self.frame.clear();
        self.frame_acct = None;
        self.frame_first = None;
        self.frame_res = false;
        Ok(())
    }

    fn flush_sidx(&mut self) -> Result<()> {
        if self.sidx.is_empty() {
            return Ok(());
        }
        let t = self.sidx_tmp.as_ref().unwrap();
        t.write_all_at(&self.sidx, self.sidx_len)?;
        // a fold keeps its frame index sidecar cached: every slot lookup below the frontier
        // binary-searches it (dropped, it was 12 of the 14 sampled new-side misses on sin,
        // 2026-12-01), and finish copies it from the cache
        if self.fold.as_ref().is_some_and(|fw| fw.keep) {
            self.sdrop.keep(self.sidx_len, self.sidx.len() as u64);
        }
        self.sdrop.wrote(t, self.sidx_len, self.sidx.len());
        self.sidx_crc = crc32c::crc32c_append(self.sidx_crc, &self.sidx);
        self.sidx_len += self.sidx.len() as u64;
        self.sidx.clear();
        Ok(())
    }

    pub fn add_code(&mut self, hash: &H256, code: &[u8]) -> Result<()> {
        self.add_code_res(hash, code, false)
    }

    /// `add_code` for a fold writer; `res`: one of the old base pages the code came from was
    /// in the page cache before the merge read it.
    pub fn add_code_res(&mut self, hash: &H256, code: &[u8], res: bool) -> Result<()> {
        if self.last_code.is_some_and(|l| l >= *hash) {
            return Err(Error::Invalid("base: codes not ascending".into()));
        }
        self.codes.extend_from_slice(hash);
        self.codes.extend_from_slice(&self.code_pos.to_le_bytes());
        self.codes.extend_from_slice(&(code.len() as u32).to_le_bytes());
        self.codes.extend_from_slice(&crc32c::crc32c(code).to_le_bytes());
        if let Some(fw) = self.fold.as_mut() {
            // a fold adds codes after its last frame (accounts_done): straight to the code
            // region, no temp file and no copy at finish
            if !self.frame.is_empty() {
                return Err(Error::Invalid("base: a fold's code before its last frame".into()));
            }
            let at = *self.code_at.get_or_insert(self.h.stor_off + self.h.n_frames * FRAME as u64);
            let off = at + self.code_pos;
            if fw.keep && res && !code.is_empty() {
                self.fdrop.keep(off, code.len() as u64);
                fw.kept += code.len() as u64;
            }
            self.f.write_all_at(code, off)?;
            self.fdrop.wrote(&self.f, off, code.len());
            if let Some(p) = self.pace.as_mut() {
                p.add(code.len() as u64);
            }
        } else {
            if self.code_tmp.is_none() {
                self.code_tmp = Some(unlinked_tmp(&self.path, ".code")?);
            }
            let tmp = self.code_tmp.as_ref().unwrap();
            tmp.write_all_at(code, self.code_pos)?;
            self.cdrop.wrote(tmp, self.code_pos, code.len());
        }
        self.code_pos += code.len() as u64;
        self.h.n_codes += 1;
        self.last_code = Some(*hash);
        Ok(())
    }

    pub fn finish(mut self, five_fields: bool, network_id: u64, height: u64, block_hash: H256, state_root: H256) -> Result<Header> {
        self.flush_accounts(true)?;
        self.flush_frame()?;
        let h = &mut self.h;
        h.five_fields = five_fields;
        h.network_id = network_id;
        h.height = height;
        h.block_hash = block_hash;
        h.state_root = state_root;
        h.code_off = h.stor_off + h.n_frames * FRAME as u64;
        h.code_len = self.code_pos;
        if self.code_at.is_some_and(|a| a != h.code_off) {
            return Err(Error::Invalid("base: frames after a fold's codes".into()));
        }
        let t0 = Instant::now();
        // copy code bytes (a fold wrote them in place already)
        let mut buf = vec![0u8; 1 << 20];
        if let Some(tmp) = self.code_tmp.take() {
            let mut off = 0u64;
            while off < self.code_pos {
                let n = ((self.code_pos - off) as usize).min(buf.len());
                tmp.read_exact_at(&mut buf[..n], off)?;
                drop_cache(&tmp, off, n as u64);
                self.f.write_all_at(&buf[..n], h.code_off + off)?;
                self.fdrop.wrote(&self.f, h.code_off + off, n);
                off += n as u64;
            }
        }
        // the frame index, from its temp file (crc carried on into the rest of the index)
        self.flush_sidx()?;
        let h = &mut self.h;
        h.sidx_off = h.code_off + h.code_len;
        // a fold keeps the whole index (frame index, code index, crcs, tops) cached: the new
        // base's open checks its crc and every lookup reads it, so dropping it here would read
        // it straight back (850 MB on mainnet)
        let keep_idx = self.fold.as_ref().is_some_and(|fw| fw.keep);
        let st = self.sidx_tmp.take().unwrap();
        let mut crc = 0u32;
        let mut off = 0u64;
        while off < self.sidx_len {
            let n = ((self.sidx_len - off) as usize).min(buf.len());
            st.read_exact_at(&mut buf[..n], off)?;
            crc = crc32c::crc32c_append(crc, &buf[..n]);
            self.f.write_all_at(&buf[..n], h.sidx_off + off)?;
            if keep_idx {
                self.fdrop.keep(h.sidx_off + off, n as u64);
            }
            self.fdrop.wrote(&self.f, h.sidx_off + off, n);
            if let Some(p) = self.pace.as_mut() {
                p.add(n as u64);
            }
            off += n as u64;
        }
        drop(st);
        let t1 = Instant::now();
        let mut idx = Vec::new();
        h.cidx_off = h.sidx_off + self.sidx_len;
        idx.extend_from_slice(&self.codes);
        h.acrc_off = h.cidx_off + self.codes.len() as u64;
        for c in &self.acrc {
            idx.extend_from_slice(&c.to_le_bytes());
        }
        h.atop_off = h.acrc_off + 4 * self.acrc.len() as u64;
        fill_top(&mut self.atop, h.n_accounts);
        for v in &self.atop {
            idx.extend_from_slice(&v.to_le_bytes());
        }
        h.stop_off = h.atop_off + 8 * TOPN as u64;
        fill_top(&mut self.stop, h.n_frames);
        for v in &self.stop {
            idx.extend_from_slice(&v.to_le_bytes());
        }
        h.end = h.stop_off + 8 * TOPN as u64;
        h.idx_crc = crc32c::crc32c_append(crc, &idx);
        let (cidx_off, end) = (h.cidx_off, h.end);
        for (i, c) in idx.chunks(1 << 20).enumerate() {
            let off = cidx_off + (i << 20) as u64;
            self.f.write_all_at(c, off)?;
            if keep_idx {
                self.fdrop.keep(off, c.len() as u64);
            }
            self.fdrop.wrote(&self.f, off, c.len());
        }
        // the data is flushed window by window (sync_file_range per DROP_STEP): what is left
        // for the final sync is the last window, the header and the metadata
        let t2 = Instant::now();
        if self.fold.is_some() {
            // a fold keeps its hot pages (kept by the droppers); the rest of the last
            // windows goes
            self.adrop.flush(&self.f);
            self.fdrop.flush(&self.f);
        }
        let h = &mut self.h;
        self.f.write_all_at(&h.encode(), 0)?;
        self.f.set_len(end)?;
        self.f.sync_all()?;
        if self.fold.is_none() && fold_cache() {
            drop_cache(&self.f, 0, 0);
        }
        if self.fold.is_some() {
            let ms = |a: Instant, b: Instant| (b - a).as_secs_f64() * 1e3;
            println!(
                "FOLD end: frame index {} MB copied in {:.0} ms, index tables {} MB in {:.0} ms, last window flush + header + final sync {:.0} ms{}",
                self.sidx_len >> 20,
                ms(t0, t1),
                idx.len() >> 20,
                ms(t1, t2),
                ms(t2, Instant::now()),
                self.pace.as_ref().map(|p| format!(", paced at {:.0} MB/s", p.rate / 1e6)).unwrap_or_default()
            );
        }
        Ok(self.h.clone())
    }

}

/// A byte rate cap without credit: `add(n)` sleeps until n bytes at `rate` bytes/s have
/// passed since the later of the last due time and now (a slow stretch earns no burst).
struct Pace {
    rate: f64,
    due: Option<Instant>,
}

impl Pace {
    fn add(&mut self, n: u64) {
        let now = Instant::now();
        let due = self.due.map_or(now, |d| d.max(now)) + Duration::from_secs_f64(n as f64 / self.rate);
        self.due = Some(due);
        // sleeps in steps of at least 1 ms (a code is often a few KB)
        if due > now + Duration::from_millis(1) {
            std::thread::sleep(due - now);
        }
    }
}

/// How far a written file runs before its written pages are flushed and dropped.
const DROP_STEP: usize = 32 << 20;

/// Writes a large file around the page cache: every DROP_STEP bytes the file's dirty pages
/// are flushed (sync_file_range) and its clean pages dropped (fadvise DONTNEED), so a fold
/// that writes a 19 GB base does not push the block thread's hot pages out of the cache.
/// (faster firewood `internal/pagecache` Writer: only the range written since the last step.)
/// One Dropper per sequential stream (account table, frames, temp files). Advice only: a
/// failure costs cache, not data.
#[derive(Default)]
struct Dropper {
    lo: u64,
    hi: u64,
    /// ranges of the window that stay in the page cache (a fold's hot pages)
    keep: Vec<(u64, u64)>,
}

impl Dropper {
    /// n bytes were written at off.
    fn wrote(&mut self, f: &File, off: u64, n: usize) {
        if self.hi == self.lo {
            (self.lo, self.hi) = (off, off);
        }
        self.lo = self.lo.min(off);
        self.hi = self.hi.max(off + n as u64);
        if self.hi - self.lo >= DROP_STEP as u64 {
            self.flush(f);
        }
    }

    /// The pages of [off, off + len) (about to be written) stay cached.
    fn keep(&mut self, off: u64, len: u64) {
        match self.keep.last_mut() {
            Some(l) if l.1 == off => l.1 = off + len,
            _ => self.keep.push((off, off + len)),
        }
    }

    /// Flushes the window's dirty pages and drops its pages except the kept ones.
    fn flush(&mut self, f: &File) {
        if self.hi > self.lo && fold_cache() {
            use std::os::fd::AsRawFd;
            let fl = libc::SYNC_FILE_RANGE_WAIT_BEFORE | libc::SYNC_FILE_RANGE_WRITE | libc::SYNC_FILE_RANGE_WAIT_AFTER;
            let (lo, len) = (self.lo, self.hi - self.lo);
            if unsafe { libc::sync_file_range(f.as_raw_fd(), lo as i64, len as i64, fl) } == 0 {
                let mut a = lo;
                for &(k0, k1) in &self.keep {
                    let (k0, k1) = (k0.max(lo), k1.min(self.hi));
                    if k0 > a {
                        drop_cache(f, a, k0 - a);
                    }
                    a = a.max(k1);
                }
                if self.hi > a {
                    drop_cache(f, a, self.hi - a);
                }
            }
        }
        self.keep.clear();
        self.lo = self.hi;
    }
}

/// fallocate PUNCH_HOLE | KEEP_SIZE on [off, off + len) of f: the blocks are freed, the size
/// stays, a later read of the range returns zeros.
pub fn punch_hole(f: &File, off: u64, len: u64) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    if len == 0 {
        return Ok(());
    }
    let r = unsafe { libc::fallocate(f.as_raw_fd(), libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE, off as i64, len as i64) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// fadvise DONTNEED on [off, off + len) of f (len 0: to the end). Advice only.
fn drop_cache(f: &File, off: u64, len: u64) {
    use std::os::fd::AsRawFd;
    unsafe {
        libc::posix_fadvise(f.as_raw_fd(), off as i64, len as i64, libc::POSIX_FADV_DONTNEED);
    }
}

const PAGE: usize = 4096;

/// `Base::snapshot` bits per page: in the page cache; mapped in this process through the
/// main, the frame and the probe mapping.
pub const WAS_CACHED: u8 = 1;
pub const WAS_MAIN: u8 = 2;
pub const WAS_FRAME: u8 = 4;
pub const WAS_PROBE: u8 = 8;

/// The sampled access log of a read of [off, off + len) of mapping `m` (file `file`: the
/// base's height; region(byte offset) names the region). A fold thread's reads are not
/// logged.
pub(crate) fn stamp(file: u64, m: &[u8], off: usize, len: usize, region: impl Fn(u64) -> usize) {
    if len == 0 || !alog::ON.load(Ordering::Relaxed) || QUIET.with(|q| q.get()) {
        return;
    }
    for p in off / PAGE..=(off + len - 1) / PAGE {
        if alog::sample() {
            let mut v = 0u8;
            let hit = unsafe { libc::mincore(m.as_ptr().add(p * PAGE) as *mut libc::c_void, 1, &mut v) } == 0 && v & 1 == 1;
            alog::push(file, p as u32, region((p * PAGE) as u64) as u8, hit);
        }
    }
}

/// The fold's page cache care (Dropper with its kept hot ranges, Around); knob "nofoldcache" turns it off
/// for A/B timing only.
fn fold_cache() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| !crate::knob::on("nofoldcache"))
}



thread_local! {
    static QUIET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs this thread (the fold) at the lowest CPU priority (nice 19) and the idle IO class, so
/// the block path's CPU and disk reads go first on a 2 core box. Advice only.
pub fn background_thread() {
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        libc::setpriority(libc::PRIO_PROCESS, tid, 19);
        // ioprio_set(IOPRIO_WHO_PROCESS = 1, tid, IOPRIO_CLASS_IDLE = 3 << 13)
        libc::syscall(libc::SYS_ioprio_set, 1, tid, 3 << 13);
    }
}

/// This thread's base reads are not in the access log (the fold's merge: only the block
/// path's reads are).
pub fn quiet_thread() {
    QUIET.with(|q| q.set(true));
}

/// One base read of the block path, for the access log (`--access-log-min`).
#[derive(Clone, Copy, Debug)]
pub struct Access {
    /// CLOCK_REALTIME ns
    pub t_ns: u64,
    /// the block the node works on (`access_set`)
    pub height: u64,
    /// the base file: its height
    pub file: u64,
    /// 4 KiB page of the file
    pub page: u32,
    /// 0 accounts, 1 slots, 2 code, 3 index
    pub region: u8,
    /// what the node does (`access_set`): 1 execute, 2 layer (writes + trie root), 3 persist
    /// (store apply), 4 search hook, 0 other
    pub phase: u8,
    /// the page was in the page cache just before the read (mincore)
    pub hit: bool,
}

/// The access log: off unless enabled; when on, it keeps the last `before` seconds of reads
/// in memory, and once armed (a fold requested, or the ACCESSLOG file) it keeps everything
/// until it is taken. No disk IO while it records; one page read in `set_sample` is logged (one
/// mincore and one locked push each).
pub mod alog {
    use super::Access;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
    use std::sync::Mutex;

    pub(super) static ON: AtomicBool = AtomicBool::new(false);
    static HEIGHT: AtomicU64 = AtomicU64::new(0);
    static PHASE: AtomicU8 = AtomicU8::new(0);
    struct Log {
        ev: VecDeque<Access>,
        armed: bool,
        before_ns: u64,
    }
    static LOG: Mutex<Log> = Mutex::new(Log { ev: VecDeque::new(), armed: false, before_ns: 0 });

    pub fn now_ns() -> u64 {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut t) };
        t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
    }

    static AFTER_NS: AtomicU64 = AtomicU64::new(0);
    static END_NS: AtomicU64 = AtomicU64::new(0);

    /// Starts recording: the ring keeps `before_s` seconds until armed; an armed log ends
    /// `after_s` seconds after the fold switch (or after the ACCESSLOG file was seen).
    pub fn enable(before_s: u64, after_s: u64) {
        LOG.lock().unwrap().before_ns = before_s * 1_000_000_000;
        AFTER_NS.store(after_s * 1_000_000_000, Ordering::Relaxed);
        ON.store(true, Ordering::Relaxed);
    }

    /// A fold switched: an armed log ends `after_s` from now.
    pub fn switched() {
        if armed() {
            END_NS.store(now_ns() + AFTER_NS.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }

    /// Between blocks (cheap: one stat when on): `dir/ACCESSLOG` arms the log and ends it
    /// `after_s` from now; an ended log is written to `dir/access-<t>.log` on a side thread.
    pub fn poll(dir: &std::path::Path) {
        if !on() {
            return;
        }
        let trig = dir.join("ACCESSLOG");
        if trig.exists() {
            let _ = std::fs::remove_file(&trig);
            arm();
            END_NS.store(now_ns() + AFTER_NS.load(Ordering::Relaxed), Ordering::Relaxed);
            println!("ACCESS LOG armed: ACCESSLOG file, ends in {} s", AFTER_NS.load(Ordering::Relaxed) / 1_000_000_000);
        }
        let end = END_NS.load(Ordering::Relaxed);
        if end != 0 && now_ns() >= end {
            END_NS.store(0, Ordering::Relaxed);
            let ev = take();
            let path = dir.join(format!("access-{}.log", now_ns() / 1_000_000_000));
            let _ = std::thread::Builder::new().name("access-log".into()).spawn(move || match write(&path, &ev) {
                Ok(()) => println!("ACCESS LOG written: {} reads to {}", ev.len(), path.display()),
                Err(e) => println!("ACCESS LOG write failed: {}: {e}", path.display()),
            });
        }
    }

    pub fn on() -> bool {
        ON.load(Ordering::Relaxed)
    }

    /// One read in `sample` (default 64) is logged, counted per thread: a mincore and a
    /// locked push on every base read doubled small-block execution (0.88 to
    /// 1.81 ms).
    static SAMPLE: AtomicU32 = AtomicU32::new(64);
    pub fn set_sample(n: u32) {
        SAMPLE.store(n.max(1), Ordering::Relaxed);
    }
    pub(super) fn sample() -> bool {
        thread_local! {
            static N: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        }
        N.with(|n| {
            let v = n.get().wrapping_add(1);
            n.set(v);
            v % SAMPLE.load(Ordering::Relaxed) == 0
        })
    }

    /// The block height and phase that the next reads belong to.
    pub fn set(height: u64, phase: u8) {
        if on() {
            HEIGHT.store(height, Ordering::Relaxed);
            PHASE.store(phase, Ordering::Relaxed);
        }
    }

    /// Keep everything from now on (and the ring before it). False if already armed or off.
    pub fn arm() -> bool {
        if !on() {
            return false;
        }
        let mut l = LOG.lock().unwrap();
        !std::mem::replace(&mut l.armed, true)
    }

    pub fn armed() -> bool {
        on() && LOG.lock().unwrap().armed
    }

    /// The recorded reads; disarms (the ring starts again).
    pub fn take() -> Vec<Access> {
        let mut l = LOG.lock().unwrap();
        l.armed = false;
        std::mem::take(&mut l.ev).into()
    }

    pub(super) fn push(file: u64, page: u32, region: u8, hit: bool) {
        let t_ns = now_ns();
        let a = Access { t_ns, height: HEIGHT.load(Ordering::Relaxed), file, page, region, phase: PHASE.load(Ordering::Relaxed), hit };
        let mut l = LOG.lock().unwrap();
        if !l.armed {
            let cut = t_ns.saturating_sub(l.before_ns);
            while l.ev.front().is_some_and(|e| e.t_ns < cut) {
                l.ev.pop_front();
            }
        }
        l.ev.push_back(a);
    }

    /// Writes the reads as text: a header line, then `t_ns height file page region phase hit`.
    pub fn write(path: &std::path::Path, ev: &[Access]) -> std::io::Result<()> {
        use std::io::Write;
        let mut w = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(path)?);
        writeln!(w, "# t_ns height file page region(0 acct 1 slot 2 code 3 index) phase(1 exec 2 layer 3 persist 4 search 0 other) hit")?;
        for e in ev {
            writeln!(w, "{} {} {} {} {} {} {}", e.t_ns, e.height, e.file, e.page, e.region, e.phase, e.hit as u8)?;
        }
        w.flush()
    }
}


/// A window of a fold's read of the old base (faster firewood `DropCold`): the residency of
/// the window's pages is taken before the first read in it, and when the read moves on, the
/// pages that were not resident before are dropped again, so the fold's 19 GB pass leaves
/// the page cache as it found it.
#[derive(Default)]
pub struct Around {
    lo: usize,
    hi: usize,
    was: Vec<u8>,
}

impl AcctRec {
    fn acct_encode_into(&self, b: &mut [u8]) {
        self.encode(b)
    }
}

/// Top index: entry t = first ordinal whose key's first two bytes are >= t; entry 65536 = n.
fn fill_top(t: &mut [u64], n: u64) {
    t[TOPN - 1] = n;
    for i in (0..TOPN - 1).rev() {
        if t[i] == u64::MAX {
            t[i] = t[i + 1];
        }
    }
}

/// An opened base.
pub struct Base {
    pub h: Header,
    m: Mmap,
    /// The storage frames again, MADV_RANDOM, for point lookups (`slot`): a cold fault reads
    /// its 4 KiB page, not the 128 KiB readaround of `m` (sin: 0.32 vs 0.66 ms per random
    /// read; slots are in hash order, so the neighbours are rarely read next). Sequential
    /// passes (the fold's cursor, `slots_range`) keep `m`. None under knob "frame_readaround".
    mr: Option<Mmap>,
    f: File,
    path: PathBuf,
    achk: Vec<AtomicU64>,
    fchk: Vec<AtomicU64>,
    cchk: Vec<AtomicU64>,
    /// punched by a fold (`punch`): account table bytes below this, storage frames below this
    /// index. A read there is a routing bug: an error, never the zeros of the hole.
    gone_acct: AtomicU64,
    gone_frames: AtomicU64,
    /// The whole file again, MADV_RANDOM, for the probing reads (`*_probe`, the node's
    /// prefetch); mapped on first use.
    pm: std::sync::OnceLock<Option<Mmap>>,
}

fn bits(n: u64) -> Vec<AtomicU64> {
    (0..n.div_ceil(64)).map(|_| AtomicU64::new(0)).collect()
}

impl Base {
    pub fn open(path: &Path) -> Result<Base> {
        let f = File::open(path)?;
        let m = unsafe { Mmap::map(&f)? };
        let h = Header::decode(&m)?;
        if h.end != m.len() as u64 || h.sidx_off != h.code_off + h.code_len {
            return corrupt("base: size");
        }
        let idx_len = h.n_frames as usize * SIDX + h.n_codes as usize * CIDX;
        let nchunks = (h.n_accounts * AREC as u64).div_ceil(CHUNK as u64);
        if h.cidx_off != h.sidx_off + (h.n_frames as usize * SIDX) as u64
            || h.acrc_off != h.sidx_off + idx_len as u64
            || h.atop_off != h.acrc_off + 4 * nchunks
            || h.stop_off != h.atop_off + 8 * TOPN as u64
            || h.end != h.stop_off + 8 * TOPN as u64
            || h.code_off != h.stor_off + h.n_frames * FRAME as u64
            || h.stor_off < h.acct_off + nchunks * CHUNK as u64
        {
            return corrupt("base: layout");
        }
        if crc32c::crc32c(&m[h.sidx_off as usize..h.end as usize]) != h.idx_crc {
            return corrupt("base: index crc");
        }
        let achk = bits(nchunks);
        let fchk = bits(h.n_frames);
        let cchk = bits(h.n_codes);
        let mr = if h.n_frames > 0 && !crate::knob::on("frame_readaround") {
            let mr = unsafe { memmap2::MmapOptions::new().offset(h.stor_off).len(h.n_frames as usize * FRAME).map(&f)? };
            mr.advise(memmap2::Advice::Random)?;
            Some(mr)
        } else {
            None
        };
        Ok(Base { h, m, mr, f, path: path.to_path_buf(), achk, fchk, cchk, gone_acct: AtomicU64::new(0), gone_frames: AtomicU64::new(0), pm: std::sync::OnceLock::new() })
    }


    /// The punch limits that keep every lookup at or above the frontier whole: accounts at or
    /// above `acct`, slots at or above `(sa, ss)`. Accounts: the table bytes before acct's
    /// 2-byte prefix bucket, page aligned down (a lookup of a key with prefix t probes only
    /// ordinals from atop[t]). Slots: the frames before the one that holds (sa, ss) (a lookup
    /// of (a, s) >= (sa, ss) reads only frame_for(a, s) and on; the frame index itself is
    /// never punched).
    pub fn punch_limits(&self, acct: &H256, sa: &H256, ss: &H256) -> (u64, u64) {
        let t = u16::from_be_bytes([acct[0], acct[1]]) as usize;
        let ord = self.top(self.h.atop_off, t).min(self.h.n_accounts);
        let byte = (self.h.acct_off + ord * AREC as u64) & !(PAGE as u64 - 1);
        (byte.max(self.h.acct_off), self.frame_for(sa, ss).unwrap_or(0))
    }

    /// Everything a fold's merge passed: the whole account table and every frame.
    pub fn punch_all(&self) -> (u64, u64) {
        (self.h.stor_off, self.h.n_frames)
    }

    /// Marks [acct_off, acct_end) of the account table and frames [0, frames) as gone (reads
    /// there fail), without freeing anything (a restart marks what a crashed fold punched).
    pub fn mark_gone(&self, acct_end: u64, frames: u64) {
        self.gone_acct.fetch_max(acct_end.min(self.h.stor_off), Ordering::SeqCst);
        self.gone_frames.fetch_max(frames.min(self.h.n_frames), Ordering::SeqCst);
    }

    /// Frees the blocks of the account table below `acct_end` and of the frames below `frames`
    /// (fallocate PUNCH_HOLE | KEEP_SIZE on `fd`, a writable descriptor of this file), after
    /// marking them gone. Returns the bytes newly punched.
    pub fn punch(&self, fd: &File, acct_end: u64, frames: u64) -> std::io::Result<u64> {
        let (a0, f0) = (self.gone_acct.load(Ordering::SeqCst).max(self.h.acct_off), self.gone_frames.load(Ordering::SeqCst));
        let (a1, f1) = (acct_end.min(self.h.stor_off), frames.min(self.h.n_frames));
        self.mark_gone(a1, f1);
        let mut n = 0;
        if a1 > a0 {
            punch_hole(fd, a0, a1 - a0)?;
            n += a1 - a0;
        }
        if f1 > f0 {
            let (lo, hi) = (self.h.stor_off + f0 * FRAME as u64, self.h.stor_off + f1 * FRAME as u64);
            punch_hole(fd, lo, hi - lo)?;
            n += hi - lo;
        }
        Ok(n)
    }

    /// The path of the file.
    pub fn path(&self) -> &Path {
        &self.path
    }


    /// Drops the page tables of the whole mapping 64 MB at a time (MADV_DONTNEED), so
    /// that the final munmap is short. One munmap of a 19 GB mapping with most pages
    /// resident holds the process's mmap lock for about 0.3 s, which stalls the block
    /// thread (page faults, thread stacks). Call only on a base nobody reads any more.
    pub fn release_pages(&self) {
        const STEP: usize = 64 << 20;
        for m in std::iter::once(&self.m).chain(&self.mr).chain(self.pm.get().and_then(|x| x.as_ref())) {
            let mut off = 0;
            while off < m.len() {
                let len = STEP.min(m.len() - off);
                unsafe {
                    let _ = m.unchecked_advise_range(memmap2::UncheckedAdvice::DontNeed, off, len);
                }
                off += len;
            }
        }
    }

    fn checked(bm: &[AtomicU64], i: u64) -> bool {
        bm[(i / 64) as usize].load(Ordering::Relaxed) & (1 << (i % 64)) != 0
    }
    fn mark(bm: &[AtomicU64], i: u64) {
        bm[(i / 64) as usize].fetch_or(1 << (i % 64), Ordering::Relaxed);
    }

    fn check_achunk(&self, c: u64) -> Result<()> {
        if Self::checked(&self.achk, c) {
            return Ok(());
        }
        let off = (self.h.acct_off + c * CHUNK as u64) as usize;
        let want = u32::from_le_bytes(self.m[(self.h.acrc_off + 4 * c) as usize..][..4].try_into().unwrap());
        if crc32c::crc32c(&self.m[off..off + CHUNK]) != want {
            return corrupt(format!("base: account chunk {c} crc"));
        }
        Self::mark(&self.achk, c);
        Ok(())
    }

    /// Account record by ordinal (checked).
    pub fn acct_at(&self, i: u64) -> Result<AcctRec> {
        if self.h.acct_off + (i * AREC as u64) < self.gone_acct.load(Ordering::Relaxed) {
            return corrupt(format!("base: account {i} read in a punched range (fold routing bug)"));
        }
        let off = i * AREC as u64;
        let c0 = off / CHUNK as u64;
        let c1 = (off + AREC as u64 - 1) / CHUNK as u64;
        self.stamp((self.h.acct_off + off) as usize, AREC);
        self.check_achunk(c0)?;
        if c1 != c0 {
            self.check_achunk(c1)?;
        }
        let p = (self.h.acct_off + off) as usize;
        Ok(AcctRec::decode(&self.m[p..p + AREC]))
    }

    fn acct_key(&self, i: u64) -> Result<H256> {
        Ok(self.acct_at(i)?.hash)
    }

    fn top(&self, off: u64, t: usize) -> u64 {
        get(&self.m, (off + 8 * t as u64) as usize)
    }

    /// First account ordinal with hash >= k.
    pub fn acct_lower_bound(&self, k: &H256) -> Result<u64> {
        let t = u16::from_be_bytes([k[0], k[1]]) as usize;
        let (mut lo, mut hi) = (self.top(self.h.atop_off, t), self.top(self.h.atop_off, t + 1));
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.acct_key(mid)? < *k {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    pub fn account(&self, k: &H256) -> Result<Option<AcctRec>> {
        let i = self.acct_lower_bound(k)?;
        if i < self.h.n_accounts {
            let r = self.acct_at(i)?;
            if r.hash == *k {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    fn sidx(&self, i: u64) -> &[u8] {
        let p = (self.h.sidx_off + i * SIDX as u64) as usize;
        self.stamp(p, SIDX);
        &self.m[p..p + SIDX]
    }

    /// The frame bytes (used part), checked.
    fn frame(&self, i: u64) -> Result<&[u8]> {
        self.frame_via(i, false)
    }

    /// Frame i, read through `mr` when `point` (a single lookup) and it exists.
    fn frame_via(&self, i: u64, point: bool) -> Result<&[u8]> {
        if i < self.gone_frames.load(Ordering::Relaxed) {
            return corrupt(format!("base: storage frame {i} read in a punched range (fold routing bug)"));
        }
        let e = self.sidx(i);
        let used = u32::from_le_bytes(e[68..72].try_into().unwrap()) as usize;
        let p = (self.h.stor_off + i * FRAME as u64) as usize;
        let fr = match &self.mr {
            Some(mr) if point => &mr[i as usize * FRAME..(i as usize + 1) * FRAME],
            _ => &self.m[p..p + FRAME],
        };
        self.stamp(p, FRAME);
        if !Self::checked(&self.fchk, i) {
            if crc32c::crc32c(fr) != u32::from_le_bytes(e[64..68].try_into().unwrap()) || used > FRAME {
                return corrupt(format!("base: storage frame {i} crc"));
            }
            Self::mark(&self.fchk, i);
        }
        Ok(&fr[..used])
    }

    /// Frame that holds (a, s) if present: the last frame whose first key <= (a, s).
    fn frame_for(&self, a: &H256, s: &H256) -> Option<u64> {
        let n = self.h.n_frames;
        if n == 0 {
            return None;
        }
        let t = u16::from_be_bytes([a[0], a[1]]) as usize;
        // frames whose first account starts with t lie in [top[t], top[t+1]); the answer may be top[t]-1
        let (mut lo, mut hi) = (self.top(self.h.stop_off, t), self.top(self.h.stop_off, t + 1));
        // first frame with first key > (a,s)
        while lo < hi {
            let mid = (lo + hi) / 2;
            let e = self.sidx(mid);
            if (&e[..32], &e[32..64]) <= (&a[..], &s[..]) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            None
        } else {
            Some(lo - 1)
        }
    }

    pub fn slot(&self, a: &H256, s: &H256) -> Result<Option<H256>> {
        let Some(f) = self.frame_for(a, s) else { return Ok(None) };
        let mut it = FrameIter::new(self.frame_via(f, true)?)?;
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

    /// Appends the slots of account a with key in [lo, hi) (hi None = to the end).
    pub fn slots_range(&self, a: &H256, lo: &H256, hi: Option<&H256>, out: &mut Vec<(H256, H256)>) -> Result<()> {
        let mut f = match self.frame_for(a, lo) {
            Some(f) => f,
            None => 0,
        };
        while f < self.h.n_frames {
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

    /// Account records with hash in [lo, hi).
    pub fn accts_range(&self, lo: &H256, hi: Option<&H256>, out: &mut Vec<AcctRec>) -> Result<()> {
        let mut i = self.acct_lower_bound(lo)?;
        while i < self.h.n_accounts {
            let r = self.acct_at(i)?;
            if hi.is_some_and(|h| r.hash >= *h) {
                break;
            }
            out.push(r);
            i += 1;
        }
        Ok(())
    }

    fn cidx(&self, i: u64) -> &[u8] {
        let p = (self.h.cidx_off + i * CIDX as u64) as usize;
        self.stamp(p, CIDX);
        &self.m[p..p + CIDX]
    }

    pub fn code_at(&self, i: u64) -> Result<(H256, &[u8])> {
        let e = self.cidx(i);
        let off = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let len = u32::from_le_bytes(e[40..44].try_into().unwrap()) as u64;
        if off + len > self.h.code_len {
            return corrupt("base: code bounds");
        }
        let p = (self.h.code_off + off) as usize;
        let c = &self.m[p..p + len as usize];
        self.stamp(p, len as usize);
        if !Self::checked(&self.cchk, i) {
            if crc32c::crc32c(c) != u32::from_le_bytes(e[44..48].try_into().unwrap()) {
                return corrupt(format!("base: code {i} crc"));
            }
            Self::mark(&self.cchk, i);
        }
        Ok((e[..32].try_into().unwrap(), c))
    }

    pub fn code(&self, h: &H256) -> Result<Option<&[u8]>> {
        let (mut lo, mut hi) = (0, self.h.n_codes);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if &self.cidx(mid)[..32] < &h[..] {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < self.h.n_codes && &self.cidx(lo)[..32] == &h[..] {
            return Ok(Some(self.code_at(lo)?.1));
        }
        Ok(None)
    }

    /// Every (account hash, slot hash, value) of storage frame i (tools: a scan of the whole
    /// base, frames split over threads).
    pub fn frame_entries(&self, i: u64, mut f: impl FnMut(&H256, &H256, &[u8])) -> Result<()> {
        let mut it = FrameIter::new(self.frame(i)?)?;
        while let Some((a, s, v)) = it.next()? {
            f(a, s, v);
        }
        Ok(())
    }

    /// Sequential cursor over every slot (for the fold; its reads go through an Around).
    pub fn slot_cursor(&self) -> SlotCursor<'_> {
        SlotCursor { b: self, f: 0, buf: Vec::new(), i: 0, around: Around::default(), res: false }
    }

    /// A cursor at the first slot at or after (a, s) (a fold resumed there).
    pub fn slot_cursor_at(&self, a: &H256, s: &H256) -> Result<SlotCursor<'_>> {
        let f = self.frame_for(a, s).unwrap_or(0);
        let mut c = SlotCursor { b: self, f, buf: Vec::new(), i: 0, around: Around::default(), res: false };
        while c.peek()?.is_some_and(|e| (&e.0, &e.1) < (a, s)) {
            c.advance();
        }
        Ok(c)
    }

    // ---- the access log of the block path's reads ----

    /// A read of [off, off + len) (not on a quiet thread): sampled into the access log when
    /// it is on. Nothing else is kept per read: the fold keeps what the page cache holds.
    #[inline]
    fn stamp(&self, off: usize, len: usize) {
        stamp(self.h.height, &self.m, off, len, |p| self.region(p));
    }

    fn region(&self, off: u64) -> usize {
        if off < self.h.stor_off {
            0
        } else if off < self.h.code_off {
            1
        } else if off < self.h.sidx_off {
            2
        } else {
            3
        }
    }


    // ---- page cache: residency, the fold's read guard and kept pages, warm-up ----

    /// One byte per page of the mapping's [lo, hi) (lo page aligned): 1 when the page is in
    /// the page cache (mincore). Empty on an error.
    pub fn resident(&self, lo: usize, hi: usize) -> Vec<u8> {
        let hi = hi.min(self.m.len());
        if hi <= lo {
            return Vec::new();
        }
        let mut v = vec![0u8; (hi - lo).div_ceil(PAGE)];
        let r = unsafe { libc::mincore(self.m.as_ptr().add(lo) as *mut libc::c_void, hi - lo, v.as_mut_ptr()) };
        if r != 0 {
            return Vec::new();
        }
        for x in &mut v {
            *x &= 1;
        }
        v
    }

    /// Bytes of the main mapping (= the file).
    pub fn map_len(&self) -> usize {
        self.m.len()
    }

    /// One byte per page of the file range [lo, hi) (lo page aligned): bit 0 (`WAS_CACHED`) =
    /// in the page cache (mincore); bits 1, 2, 3 (`WAS_MAIN`, `WAS_FRAME`, `WAS_PROBE`) = mapped
    /// into THIS process through the main, the frame or the probe mapping (a present page
    /// table entry: /proc/self/pagemap bit 63; these pages count in RssFile). A mapping not
    /// open yet (probe) or not covering the page (frame below the storage) has its bit 0.
    /// Empty on an error.
    pub fn snapshot(&self, lo: usize, hi: usize) -> Vec<u8> {
        use std::os::unix::fs::FileExt;
        let mut v = self.resident(lo, hi);
        if v.is_empty() {
            return v;
        }
        let Ok(pmf) = File::open("/proc/self/pagemap") else { return Vec::new() };
        let hi = lo + v.len() * PAGE;
        let so = self.h.stor_off as usize;
        let mut buf = vec![0u8; 8 << 13];
        // file [a, b) through mapping m at mapping offset (a - shift)
        let mut mark = |m: &Mmap, shift: usize, bit: u8| -> bool {
            let (a, b) = (lo.max(shift), hi.min(m.len() + shift));
            let mut p = a;
            while p < b {
                let n = ((b - p) / PAGE).min(buf.len() / 8).max(1);
                let va = m.as_ptr() as usize + (p - shift);
                if pmf.read_exact_at(&mut buf[..n * 8], (va / PAGE * 8) as u64).is_err() {
                    return false;
                }
                for k in 0..n {
                    let e = u64::from_le_bytes(buf[k * 8..k * 8 + 8].try_into().unwrap());
                    if e >> 63 != 0 {
                        v[(p - lo) / PAGE + k] |= bit;
                    }
                }
                p += n * PAGE;
            }
            true
        };
        let mut ok = mark(&self.m, 0, WAS_MAIN);
        if let Some(mr) = &self.mr {
            ok &= mark(mr, so, WAS_FRAME);
        }
        if let Some(pm) = self.pm.get().and_then(|x| x.as_ref()) {
            ok &= mark(pm, 0, WAS_PROBE);
        }
        if ok { v } else { Vec::new() }
    }

    /// Over the file range [lo, lo + was.len() pages), with `was` from `snapshot` (or
    /// `resident`: 0 / 1 = `WAS_CACHED`): unmaps from each mapping of this process (madvise
    /// DONTNEED on the main, the frame and the probe mapping) every run of pages that the
    /// mapping did not map at the snapshot, and drops from the page cache (fadvise DONTNEED;
    /// pages another process maps stay) every run that was not cached at the snapshot. A
    /// later read of a page still cached is a minor fault; of a dropped one, a read from the
    /// file. Returns the bytes advised (madvise or fadvise).
    pub fn drop_not_was(&self, lo: usize, was: &[u8]) -> u64 {
        let so = self.h.stor_off as usize;
        let mut adv = vec![false; was.len()];
        // runs of pages with (was & bit) == 0, as file byte ranges
        let runs = |bit: u8, f: &mut dyn FnMut(usize, usize, usize, usize)| {
            let mut i = 0;
            while i < was.len() {
                if was[i] & bit != 0 {
                    i += 1;
                    continue;
                }
                let j = i + was[i..].iter().position(|&x| x & bit != 0).unwrap_or(was.len() - i);
                let (a, b) = (lo + i * PAGE, (lo + j * PAGE).min(self.m.len()));
                if a < b {
                    f(i, j, a, b);
                }
                i = j;
            }
        };
        let mut advise = |m: &Mmap, bit: u8, shift: usize| {
            runs(bit, &mut |i, j, a, b| {
                let (a, b) = (a.max(shift) - shift, (b.max(shift) - shift).min(m.len()));
                if a < b {
                    unsafe {
                        let _ = m.unchecked_advise_range(memmap2::UncheckedAdvice::DontNeed, a, b - a);
                    }
                    adv[i..j].iter_mut().for_each(|x| *x = true);
                }
            })
        };
        advise(&self.m, WAS_MAIN, 0);
        if let Some(mr) = &self.mr {
            advise(mr, WAS_FRAME, so);
        }
        if let Some(pm) = self.pm.get().and_then(|x| x.as_ref()) {
            advise(pm, WAS_PROBE, 0);
        }
        runs(WAS_CACHED, &mut |i, j, a, b| {
            drop_cache(&self.f, a as u64, (b - a) as u64);
            adv[i..j].iter_mut().for_each(|x| *x = true);
        });
        adv.iter().filter(|&&x| x).count() as u64 * PAGE as u64
    }

    /// The fold is about to read [off, off + len) of this base: starts a new window when the
    /// read leaves the current one (and drops the old window's cold pages).
    pub fn around(&self, w: &mut Around, off: usize, len: usize) {
        if !fold_cache() || off >= w.lo && off + len <= w.hi {
            return;
        }
        self.around_end(w);
        w.lo = off & !(PAGE - 1);
        w.hi = (w.lo + DROP_STEP).max(off + len).min(self.m.len());
        w.was = self.resident(w.lo, w.hi);
    }

    /// One of the pages of [off, off + len) was in the page cache when the window `w` (which
    /// holds the range: `around` was called for it) started, so before the fold read it.
    /// False when the fold does not manage the cache (no snapshot taken).
    pub fn was_resident(&self, w: &Around, off: usize, len: usize) -> bool {
        if w.was.is_empty() || off < w.lo || len == 0 {
            return false;
        }
        let (a, b) = ((off - w.lo) / PAGE, (off + len - w.lo).div_ceil(PAGE).min(w.was.len()));
        w.was[a.min(b)..b].iter().any(|&x| x != 0)
    }

    /// Ends the window: its pages that were not resident at its start are dropped from this
    /// process (madvise DONTNEED) and from the page cache (fadvise DONTNEED; pages that
    /// another process maps stay).
    pub fn around_end(&self, w: &mut Around) {
        let was = std::mem::take(&mut w.was);
        let mut i = 0;
        while i < was.len() {
            if was[i] != 0 {
                i += 1;
                continue;
            }
            let j = i + was[i..].iter().position(|&x| x != 0).unwrap_or(was.len() - i);
            let (a, b) = (w.lo + i * PAGE, (w.lo + j * PAGE).min(self.m.len()));
            if a < b {
                unsafe {
                    let _ = self.m.unchecked_advise_range(memmap2::UncheckedAdvice::DontNeed, a, b - a);
                }
                drop_cache(&self.f, a as u64, (b - a) as u64);
            }
            i = j;
        }
        w.lo = 0;
        w.hi = 0;
    }

    /// File byte range of account ordinals [a, b).
    fn acct_bytes(&self, a: u64, b: u64) -> (u64, u64) {
        (self.h.acct_off + a * AREC as u64, self.h.acct_off + b * AREC as u64)
    }

    /// Byte range of account ordinal i (for the fold's Around).
    pub fn acct_span(&self, i: u64) -> (usize, usize) {
        ((self.h.acct_off + i * AREC as u64) as usize, AREC)
    }

    /// Byte range of code i (for the fold's Around).
    pub fn code_span(&self, i: u64) -> (usize, usize) {
        let e = self.cidx(i);
        let off = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let len = u32::from_le_bytes(e[40..44].try_into().unwrap()) as u64;
        ((self.h.code_off + off) as usize, len as usize)
    }

    /// The account table bytes a lookup of k touches (its top-index bucket).
    pub fn acct_lookup_bytes(&self, k: &H256) -> (u64, u64) {
        let t = u16::from_be_bytes([k[0], k[1]]) as usize;
        self.acct_bytes(self.top(self.h.atop_off, t), self.top(self.h.atop_off, t + 1) + 1)
    }

    /// The frame bytes a lookup of slot (a, s) touches.
    pub fn slot_lookup_bytes(&self, a: &H256, s: &H256) -> Option<(u64, u64)> {
        let f = self.frame_for(a, s)?;
        Some(self.frame_bytes(f, f + 1))
    }

    fn frame_bytes(&self, a: u64, b: u64) -> (u64, u64) {
        (self.h.stor_off + a * FRAME as u64, self.h.stor_off + b * FRAME as u64)
    }

    /// Frames [a, b) that hold keys in [(a0, s0), (a1, s1)) (None: to the end).
    fn frames_of(&self, lo: (&H256, &H256), hi: Option<(&H256, &H256)>) -> (u64, u64) {
        let a = self.frame_for(lo.0, lo.1).unwrap_or(0);
        let b = match hi {
            Some(h) => self.frame_for(h.0, h.1).map_or(0, |f| f + 1),
            None => self.h.n_frames,
        };
        (a, b.max(a))
    }

    /// The frame bytes of all slots of account a.
    pub fn acct_slots_bytes(&self, a: &H256) -> (u64, u64) {
        let mut n = *a;
        let next = (0..32).rev().find(|&i| n[i] != 0xff).map(|i| {
            n[i] += 1;
            n[i + 1..].fill(0);
        });
        let (f0, f1) = self.frames_of((a, &[0; 32]), next.map(|_| (&n, &[0u8; 32])));
        self.frame_bytes(f0, f1)
    }

    /// The bytes of code h.
    pub fn code_bytes(&self, h: &H256) -> Option<(u64, u64)> {
        let (mut lo, mut hi) = (0, self.h.n_codes);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if &self.cidx(mid)[..32] < &h[..] {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < self.h.n_codes && &self.cidx(lo)[..32] == &h[..] {
            let (o, n) = self.code_span(lo);
            return Some((o as u64, (o + n) as u64));
        }
        None
    }

    /// Reads byte ranges of the file into the page cache: the ranges are taken in the given
    /// order (priority) until `budget` bytes, then read page aligned and merged in one
    /// ascending pass of preads (on its own descriptor with FADV_RANDOM, so the kernel reads
    /// only the planned pages). Returns (planned bytes taken, bytes read).
    pub fn warm(&self, ranges: impl IntoIterator<Item = (u64, u64)>, budget: u64) -> Result<(u64, u64)> {
        let mut take = Vec::new();
        let mut planned = 0u64;
        for (a, b) in ranges {
            let (a, b) = (a & !(PAGE as u64 - 1), b.div_ceil(PAGE as u64) * PAGE as u64);
            let b = b.min(self.m.len() as u64);
            if a >= b {
                continue;
            }
            if planned + (b - a) > budget {
                break;
            }
            planned += b - a;
            take.push((a, b));
        }
        take.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (a, b) in take {
            match merged.last_mut() {
                Some(l) if a <= l.1 => l.1 = l.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        let f = File::open(&self.path)?;
        {
            use std::os::fd::AsRawFd;
            unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM) };
        }
        let mut buf = vec![0u8; 1 << 20];
        let mut read = 0u64;
        for (a, b) in merged {
            let mut o = a;
            while o < b {
                let n = ((b - o) as usize).min(buf.len());
                f.read_exact_at(&mut buf[..n], o)?;
                o += n as u64;
                read += n as u64;
            }
        }
        Ok((planned, read))
    }
}

/// What a probing read (`Base::*_probe`, the node's prefetch) could not read without a page
/// fault. A probe touches a page of the file only after mincore said it is in the page
/// cache, through a MADV_RANDOM mapping (a touch of a cached page starts no readahead), and
/// never reads or writes anything else: no crc check, no checked bits, no access log.
#[derive(Default, Debug)]
pub struct Probe {
    /// the base the probe is for (its height); a probe of another base is unknown
    pub base_height: u64,
    /// pages not in the page cache: (file byte offset, region 0 acct 1 slot 2 code 3 index),
    /// the first one of each lookup's dependency chain (the later ones need its bytes)
    pub miss: Vec<(u64, u8)>,
    /// lookups that could not be probed (another base, a punched range, the fold's new
    /// side, a bad entry): nothing named
    pub unknown: u64,
    /// mincore calls made
    pub calls: u64,
}

/// The residency of a byte range of the file, taken by one mincore (`Base::span`).
struct Span<'a> {
    m: &'a [u8],
    /// page aligned start, end
    lo: usize,
    end: usize,
    v: Vec<u8>,
}

impl<'a> Span<'a> {
    /// [off, off + len) (inside the span) when its pages were resident; else None, the
    /// first cold page named.
    fn get(&self, off: usize, len: usize, b: &Base, p: &mut Probe) -> Option<&'a [u8]> {
        if off < self.lo || off + len > self.end {
            p.unknown += 1;
            return None;
        }
        for i in (off - self.lo) / PAGE..=(off + len - 1 - self.lo) / PAGE {
            if self.v[i] & 1 == 0 {
                let o = (self.lo + i * PAGE) as u64;
                p.miss.push((o, b.region(o) as u8));
                return None;
            }
        }
        Some(&self.m[off..off + len])
    }

    /// Names every cold page of the span.
    fn name_cold(&self, b: &Base, p: &mut Probe) {
        for (i, x) in self.v.iter().enumerate() {
            if x & 1 == 0 {
                let o = (self.lo + i * PAGE) as u64;
                p.miss.push((o, b.region(o) as u8));
            }
        }
    }
}

impl Base {
    fn pmap(&self) -> Option<&Mmap> {
        self.pm
            .get_or_init(|| {
                let m = unsafe { Mmap::map(&self.f) }.ok()?;
                m.advise(memmap2::Advice::Random).ok()?;
                Some(m)
            })
            .as_ref()
    }

    /// [off, off + len) when all its pages are in the page cache; else None with the
    /// missing pages in p.
    fn peek(&self, off: usize, len: usize, p: &mut Probe) -> Option<&[u8]> {
        let Some(m) = self.pmap() else {
            p.unknown += 1;
            return None;
        };
        if off + len > m.len() {
            p.unknown += 1;
            return None;
        }
        if len == 0 {
            return Some(&m[off..off]);
        }
        let lo = off & !(PAGE - 1);
        let n = (off + len - lo).div_ceil(PAGE);
        let mut small = [0u8; 4];
        let mut big = Vec::new();
        let v: &mut [u8] = if n <= small.len() {
            &mut small[..n]
        } else {
            big.resize(n, 0);
            &mut big
        };
        p.calls += 1;
        if unsafe { libc::mincore(m.as_ptr().add(lo) as *mut libc::c_void, off + len - lo, v.as_mut_ptr()) } != 0 {
            p.unknown += 1;
            return None;
        }
        let mut all = true;
        for (i, x) in v.iter().enumerate() {
            if x & 1 == 0 {
                all = false;
                let o = (lo + i * PAGE) as u64;
                p.miss.push((o, self.region(o) as u8));
            }
        }
        all.then(|| &m[off..off + len])
    }

    fn mine(&self, p: &mut Probe) -> bool {
        let ok = self.h.height == p.base_height;
        if !ok {
            p.unknown += 1;
        }
        ok
    }

    /// The top index entries t and t + 1 (one probe: they are adjacent).
    fn top_probe(&self, off: u64, t: usize, p: &mut Probe) -> Option<(u64, u64)> {
        self.peek((off + 8 * t as u64) as usize, 16, p).map(|b| (u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..].try_into().unwrap())))
    }

    /// The residency of [off, end) of the file in one mincore: a binary search inside it
    /// then needs no further call (`Span::get`).
    fn span(&self, off: usize, end: usize, p: &mut Probe) -> Option<Span<'_>> {
        let Some(m) = self.pmap() else {
            p.unknown += 1;
            return None;
        };
        if end > m.len() || off > end {
            p.unknown += 1;
            return None;
        }
        let lo = off & !(PAGE - 1);
        let mut v = vec![0u8; (end - lo).div_ceil(PAGE)];
        p.calls += 1;
        if end > lo && unsafe { libc::mincore(m.as_ptr().add(lo) as *mut libc::c_void, end - lo, v.as_mut_ptr()) } != 0 {
            p.unknown += 1;
            return None;
        }
        Some(Span { m, lo, end, v })
    }

    /// `account` without a page fault: Some(answer), or None (pages named in p, or unknown).
    pub fn account_probe(&self, k: &H256, p: &mut Probe) -> Option<Option<AcctRec>> {
        if !self.mine(p) {
            return None;
        }
        let n = self.h.n_accounts;
        let t = u16::from_be_bytes([k[0], k[1]]) as usize;
        let (mut lo, mut hi) = self.top_probe(self.h.atop_off, t, p)?;
        if hi > n || lo > hi {
            p.unknown += 1;
            return None;
        }
        // the records the search can read: [lo, hi], within the table
        let (r0, r1) = (lo, (hi + 1).min(n));
        let off = |i: u64| (self.h.acct_off + i * AREC as u64) as usize;
        if (off(r0) as u64) < self.gone_acct.load(Ordering::Relaxed) {
            p.unknown += 1;
            return None;
        }
        if r0 >= r1 {
            return Some(None);
        }
        // the real read checks a chunk's crc on first touch: the crc table entries of the
        // bucket's chunks are named when cold (the search goes on without them)
        let (c0, c1) = ((r0 * AREC as u64) / CHUNK as u64, (r1 * AREC as u64 - 1) / CHUNK as u64);
        if (c0..=c1).any(|c| !Self::checked(&self.achk, c)) {
            if let Some(sp) = self.span((self.h.acrc_off + 4 * c0) as usize, (self.h.acrc_off + 4 * (c1 + 1)) as usize, p) {
                sp.name_cold(self, p);
            }
        }
        let sp = self.span(off(r0), off(r1), p)?;
        let rec = |i: u64, p: &mut Probe| sp.get(off(i), AREC, self, p).map(AcctRec::decode);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if rec(mid, p)?.hash < *k {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < n {
            let r = rec(lo, p)?;
            if r.hash == *k {
                return Some(Some(r));
            }
        }
        Some(None)
    }

    /// `slot` without a page fault: Some(answer), or None (pages named in p, or unknown).
    pub fn slot_probe(&self, a: &H256, s: &H256, p: &mut Probe) -> Option<Option<H256>> {
        if !self.mine(p) {
            return None;
        }
        let n = self.h.n_frames;
        if n == 0 {
            return Some(None);
        }
        let t = u16::from_be_bytes([a[0], a[1]]) as usize;
        let (mut lo, mut hi) = self.top_probe(self.h.stop_off, t, p)?;
        if hi > n || lo > hi {
            p.unknown += 1;
            return None;
        }
        // the frame index entries the search and the answer read: [lo - 1, hi)
        let ent = |i: u64| (self.h.sidx_off + i * SIDX as u64) as usize;
        let sp = self.span(ent(lo.saturating_sub(1)), ent(hi.max(1)), p)?;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let e = sp.get(ent(mid), SIDX, self, p)?;
            if (&e[..32], &e[32..64]) <= (&a[..], &s[..]) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return Some(None);
        }
        let f = lo - 1;
        if f < self.gone_frames.load(Ordering::Relaxed) {
            p.unknown += 1;
            return None;
        }
        let used = u32::from_le_bytes(sp.get(ent(f), SIDX, self, p)?[68..72].try_into().unwrap()) as usize;
        if used > FRAME {
            p.unknown += 1;
            return None;
        }
        let fr = self.peek((self.h.stor_off + f * FRAME as u64) as usize, FRAME, p)?;
        let Ok(mut it) = FrameIter::new(&fr[..used]) else {
            p.unknown += 1;
            return None;
        };
        loop {
            match it.next() {
                Ok(Some((ea, es, v))) => match (ea, es).cmp(&(a, s)) {
                    std::cmp::Ordering::Less => continue,
                    std::cmp::Ordering::Equal => {
                        let mut out = [0u8; 32];
                        out[32 - v.len()..].copy_from_slice(v);
                        return Some(Some(out));
                    }
                    std::cmp::Ordering::Greater => return Some(None),
                },
                Ok(None) => return Some(None),
                Err(_) => {
                    p.unknown += 1;
                    return None;
                }
            }
        }
    }

    /// `code` without a page fault: Some(answer), or None (pages named in p, or unknown).
    pub fn code_probe(&self, h: &H256, p: &mut Probe) -> Option<Option<&[u8]>> {
        if !self.mine(p) {
            return None;
        }
        let cidx = |i: u64, p: &mut Probe| self.peek((self.h.cidx_off + i * CIDX as u64) as usize, CIDX, p);
        let (mut lo, mut hi) = (0, self.h.n_codes);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if &cidx(mid, p)?[..32] < &h[..] {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo >= self.h.n_codes {
            return Some(None);
        }
        let e = cidx(lo, p)?;
        if &e[..32] != &h[..] {
            return Some(None);
        }
        let off = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let len = u32::from_le_bytes(e[40..44].try_into().unwrap()) as u64;
        if off + len > self.h.code_len {
            p.unknown += 1;
            return None;
        }
        self.peek((self.h.code_off + off) as usize, len as usize, p).map(Some)
    }

    /// The page at file offset `off` is in the page cache (mincore; no read).
    pub fn page_resident(&self, off: u64) -> bool {
        let off = off as usize & !(PAGE - 1);
        if off >= self.m.len() {
            return false;
        }
        let mut v = 0u8;
        (unsafe { libc::mincore(self.m.as_ptr().add(off) as *mut libc::c_void, 1, &mut v) }) == 0 && v & 1 == 1
    }

    /// Starts reading the page at file offset `off` into the page cache (fadvise WILLNEED
    /// on the file: an async read of that page only; nothing waits for it).
    /// Reads the page at `off` into the page cache: one blocking pread of that page (the
    /// prefetch's reader threads). False on a read error.
    pub fn read_page(&self, off: u64) -> bool {
        use std::os::unix::fs::FileExt;
        let mut b = [0u8; PAGE];
        self.f.read_at(&mut b, off & !(PAGE as u64 - 1)).is_ok()
    }

    pub fn willneed(&self, off: u64) {
        use std::os::fd::AsRawFd;
        unsafe {
            libc::posix_fadvise(self.f.as_raw_fd(), (off & !(PAGE as u64 - 1)) as i64, PAGE as i64, libc::POSIX_FADV_WILLNEED);
        }
    }
}

/// Decodes one frame's entries.
pub struct FrameIter<'a> {
    b: &'a [u8],
    acct: Option<&'a H256>,
}

impl<'a> FrameIter<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Result<Self> {
        if b.first() != Some(&1) {
            return corrupt("base: frame does not start with an account");
        }
        Ok(FrameIter { b, acct: None })
    }
    #[allow(clippy::type_complexity)]
    pub(crate) fn next(&mut self) -> Result<Option<(&'a H256, &'a H256, &'a [u8])>> {
        loop {
            let b = self.b;
            match b.first() {
                None => return Ok(None),
                Some(1) if b.len() >= 33 => {
                    self.acct = Some(b[1..33].try_into().unwrap());
                    self.b = &b[33..];
                }
                Some(2) if b.len() >= 34 => {
                    let vl = b[33] as usize;
                    if vl == 0 || vl > 32 || b.len() < 34 + vl {
                        return corrupt("base: slot entry");
                    }
                    let a = self.acct.ok_or(Error::Corrupt("base: slot before account".into()))?;
                    self.b = &b[34 + vl..];
                    return Ok(Some((a, b[1..33].try_into().unwrap(), &b[34..34 + vl])));
                }
                _ => return corrupt("base: frame entry"),
            }
        }
    }
}

pub struct SlotCursor<'a> {
    b: &'a Base,
    f: u64,
    buf: Vec<(H256, H256, H256)>,
    i: usize,
    around: Around,
    /// that frame was in the page cache before the cursor read it
    res: bool,
}

impl SlotCursor<'_> {
    /// The old frame the next entry comes from was in the page cache before this read.
    pub fn resident(&self) -> bool {
        self.res
    }

    /// The next (acct, slot, value) without consuming it.
    pub fn peek(&mut self) -> Result<Option<&(H256, H256, H256)>> {
        while self.i >= self.buf.len() {
            if self.f >= self.b.h.n_frames {
                return Ok(None);
            }
            self.buf.clear();
            self.i = 0;
            let off = self.b.h.stor_off + self.f * FRAME as u64;
            self.b.around(&mut self.around, off as usize, FRAME);
            self.res = self.b.was_resident(&self.around, off as usize, FRAME);
            let mut it = FrameIter::new(self.b.frame(self.f)?)?;
            while let Some((a, s, v)) = it.next()? {
                let mut w = [0u8; 32];
                w[32 - v.len()..].copy_from_slice(v);
                self.buf.push((*a, *s, w));
            }
            self.f += 1;
        }
        Ok(Some(&self.buf[self.i]))
    }
    pub fn advance(&mut self) {
        self.i += 1;
    }
}

impl Drop for SlotCursor<'_> {
    fn drop(&mut self) {
        self.b.around_end(&mut self.around);
    }
}
