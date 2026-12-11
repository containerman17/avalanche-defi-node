//! The write log: one segment file per fold period, `log-<first height>.wal`.
//! Record v1: `magic u32 | len u32 | crc32c(payload) u32 | payload = root 32 | BlockWrites`.
//! Record v2 (archive mode, magic "DNW2"): `payload = root 32 | wlen u32 | BlockWrites |
//! olen u32 | olds | rlen u32 | raw block bytes` (olds: `archive::Olds`). Both versions
//! replay; a segment may hold both.
//! A bad record at the end of the last segment is a torn tail (cut off); a bad record
//! followed by a good one, or anywhere in an older segment, is corruption.

use crate::types::*;
use crate::writes::BlockWrites;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const MAGIC: u32 = 0x4c57_4e44; // "DNWL"
const MAGIC2: u32 = 0x3257_4e44; // "DNW2"

pub fn seg_name(first: u64) -> String {
    format!("log-{first:020}.wal")
}

pub fn segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let n = e.file_name().to_string_lossy().to_string();
        if let Some(x) = n.strip_prefix("log-").and_then(|s| s.strip_suffix(".wal")) {
            if let Ok(h) = x.parse::<u64>() {
                v.push((h, e.path()));
            }
        }
    }
    v.sort();
    Ok(v)
}

/// Work for the log thread, done in order.
enum Op {
    /// one encoded record: write(2) at the end of the open segment
    Rec(Vec<u8>),
    /// fdatasync, then the durable height becomes this height
    Sync(u64),
    /// fdatasync the open segment (the durable height becomes h), then open the next one
    /// (`log-<h + 1>.wal`, created and its directory synced); the sender is told when done
    Seal(u64, PathBuf, Option<std::sync::mpsc::SyncSender<()>>),
    /// tell the sender: everything before is done
    Wait(std::sync::mpsc::SyncSender<()>),
}

/// The open log segment. The block thread only encodes records; the write(2) and the
/// fdatasync run in order on the log thread ("wal"), so no disk call of the log sits on the
/// block path. `durable()` is the last height whose record is synced; the store names a
/// base in the manifest only at or below it (the rule `settle` kept by syncing inline).
pub struct Wal {
    tx: std::sync::mpsc::Sender<Op>,
    job: Option<std::thread::JoinHandle<()>>,
    /// the first error of the log thread (it stops writing after it)
    err: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    durable: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub path: PathBuf,
    /// the height of the segment's first block
    pub first: u64,
    /// bytes in the segment file (records appended so far, written or queued)
    pub bytes: u64,
    buf: Vec<u8>,
}

fn log_thread(mut f: File, rx: std::sync::mpsc::Receiver<Op>, err: std::sync::Arc<std::sync::Mutex<Option<String>>>, durable: std::sync::Arc<std::sync::atomic::AtomicU64>) {
    let step = |f: &mut File, op: Op| -> Result<()> {
        match op {
            Op::Rec(b) => f.write_all(&b)?,
            Op::Sync(h) => {
                f.sync_data()?;
                durable.fetch_max(h, std::sync::atomic::Ordering::Release);
            }
            Op::Seal(h, next, done) => {
                f.sync_data()?;
                durable.fetch_max(h, std::sync::atomic::Ordering::Release);
                *f = OpenOptions::new().create(true).append(true).open(&next)?;
                sync_dir(next.parent().unwrap_or(Path::new(".")))?;
                if let Some(d) = done {
                    let _ = d.send(());
                }
            }
            Op::Wait(d) => {
                let _ = d.send(());
            }
        }
        Ok(())
    };
    for op in rx {
        if err.lock().unwrap().is_some() {
            // after a failure nothing more is written (the next call reports it)
            if let Op::Wait(d) | Op::Seal(_, _, Some(d)) = op {
                let _ = d.send(());
            }
            continue;
        }
        if let Err(e) = step(&mut f, op) {
            eprintln!("LOG WRITE FAILED: {e}");
            *err.lock().unwrap() = Some(e.to_string());
        }
    }
    if err.lock().unwrap().is_none() {
        if let Err(e) = f.sync_data() {
            *err.lock().unwrap() = Some(e.to_string());
        }
    }
}

impl Wal {
    fn start(f: File, path: PathBuf, first: u64, bytes: u64) -> Wal {
        let (tx, rx) = std::sync::mpsc::channel();
        let err = std::sync::Arc::new(std::sync::Mutex::new(None));
        // every record before `first` is durable (replayed from synced files or a base)
        let durable = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(first.saturating_sub(1)));
        let (e, d) = (err.clone(), durable.clone());
        let job = std::thread::Builder::new().name("wal".into()).spawn(move || log_thread(f, rx, e, d)).expect("spawn the log thread");
        Wal { tx, job: Some(job), err, durable, path, first, bytes, buf: Vec::new() }
    }

    pub fn create(dir: &Path, first: u64) -> Result<Wal> {
        let path = dir.join(seg_name(first));
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        sync_dir(dir)?;
        let bytes = f.metadata()?.len();
        Ok(Wal::start(f, path, first, bytes))
    }

    /// Reopens a segment for append after truncating it to `len` (its last good record end).
    /// `last`: the height of its last good record (durable: the file was synced here).
    pub fn reopen(path: &Path, first: u64, len: u64, last: u64) -> Result<Wal> {
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(len)?;
        f.sync_all()?;
        let f = OpenOptions::new().append(true).open(path)?;
        let w = Wal::start(f, path.to_owned(), first, len);
        w.durable.fetch_max(last, std::sync::atomic::Ordering::Release);
        Ok(w)
    }

    /// The last height whose record is on disk (synced).
    /// The synced height, shared (the fold thread waits on it).
    pub fn durable_arc(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.durable.clone()
    }

    pub fn durable(&self) -> u64 {
        self.durable.load(std::sync::atomic::Ordering::Acquire)
    }

    fn check(&self) -> Result<()> {
        match &*self.err.lock().unwrap() {
            Some(e) => Err(Error::Invalid(format!("log write failed: {e}"))),
            None => Ok(()),
        }
    }

    fn send(&mut self, op: Op) -> Result<()> {
        self.check()?;
        self.tx.send(op).map_err(|_| Error::Invalid("log thread gone".into()))
    }

    fn queue(&mut self) -> Result<()> {
        self.bytes += self.buf.len() as u64;
        let b = std::mem::take(&mut self.buf);
        self.send(Op::Rec(b))
    }

    /// Asks the log thread to sync every record queued so far, as height h (not waited for).
    pub fn request_sync(&mut self, h: u64) -> Result<()> {
        self.send(Op::Sync(h))
    }

    /// Seals this segment at height h (synced on the log thread) and continues in the next
    /// one, `log-<h + 1>.wal`. `wait`: returns only once the sealed file is synced (archive
    /// mode reads it at once).
    pub fn seal(&mut self, dir: &Path, h: u64, wait: bool) -> Result<PathBuf> {
        let next = dir.join(seg_name(h + 1));
        let (dtx, drx) = std::sync::mpsc::sync_channel(1);
        self.send(Op::Seal(h, next.clone(), wait.then_some(dtx)))?;
        if wait {
            drx.recv().map_err(|_| Error::Invalid("log thread gone".into()))?;
            self.check()?;
        }
        let sealed = std::mem::replace(&mut self.path, next);
        self.first = h + 1;
        self.bytes = 0;
        Ok(sealed)
    }

    /// Writes and syncs everything queued, waits for it, and stops the log thread.
    pub fn close(&mut self) -> Result<()> {
        let (tx, _) = std::sync::mpsc::channel();
        drop(std::mem::replace(&mut self.tx, tx));
        if let Some(j) = self.job.take() {
            j.join().map_err(|_| Error::Invalid("log thread panicked".into()))?;
        }
        self.check()
    }

    pub fn append(&mut self, root: &H256, w: &BlockWrites) -> Result<()> {
        self.buf.clear();
        self.buf.extend_from_slice(&[0u8; 12]);
        self.buf.extend_from_slice(root);
        w.encode(&mut self.buf);
        let len = (self.buf.len() - 12) as u32;
        let crc = crc32c::crc32c(&self.buf[12..]);
        self.buf[..4].copy_from_slice(&MAGIC.to_le_bytes());
        self.buf[4..8].copy_from_slice(&len.to_le_bytes());
        self.buf[8..12].copy_from_slice(&crc.to_le_bytes());
        self.queue()
    }

    /// A v2 record: the block's writes, their old values (encoded by the store) and the raw
    /// block bytes. The buffer is reused: no allocation per block once it has grown.
    pub fn append_v2(&mut self, root: &H256, w: &BlockWrites, olds: &[u8], raw: &[u8]) -> Result<()> {
        self.buf.clear();
        self.buf.extend_from_slice(&[0u8; 12]);
        self.buf.extend_from_slice(root);
        self.buf.extend_from_slice(&[0u8; 4]);
        w.encode(&mut self.buf);
        let wlen = (self.buf.len() - 48) as u32;
        self.buf[44..48].copy_from_slice(&wlen.to_le_bytes());
        self.buf.extend_from_slice(&(olds.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(olds);
        self.buf.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(raw);
        let len = (self.buf.len() - 12) as u32;
        let crc = crc32c::crc32c(&self.buf[12..]);
        self.buf[..4].copy_from_slice(&MAGIC2.to_le_bytes());
        self.buf[4..8].copy_from_slice(&len.to_le_bytes());
        self.buf[8..12].copy_from_slice(&crc.to_le_bytes());
        self.queue()
    }

    /// Syncs every queued record and waits for it (tests, tools).
    pub fn sync(&mut self) -> Result<()> {
        self.sync_wait(0)
    }

    /// Syncs every queued record as height h and waits for it.
    pub fn sync_wait(&mut self, h: u64) -> Result<()> {
        self.send(Op::Sync(h))?;
        let (dtx, drx) = std::sync::mpsc::sync_channel(1);
        self.send(Op::Wait(dtx))?;
        drx.recv().map_err(|_| Error::Invalid("log thread gone".into()))?;
        self.check()
    }
}

impl Drop for Wal {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// True when the segment holds a v1 record (written without archive mode). Walks the
/// record headers only (one 12 B read per record), up to the end or the first bad header.
pub fn any_v1(path: &Path) -> Result<bool> {
    use std::os::unix::fs::FileExt;
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut p = 0u64;
    let mut h = [0u8; 12];
    while p + 12 <= len {
        f.read_exact_at(&mut h, p)?;
        match u32::from_le_bytes(h[..4].try_into().unwrap()) {
            MAGIC => return Ok(true),
            MAGIC2 => p += 12 + u32::from_le_bytes(h[4..8].try_into().unwrap()) as u64,
            _ => break,
        }
    }
    Ok(false)
}

/// True when the segment's first record is v1 (an old-format section: no old values).
pub fn first_is_v1(path: &Path) -> Result<bool> {
    use std::os::unix::fs::FileExt;
    let f = File::open(path)?;
    let mut h = [0u8; 4];
    Ok(f.read_exact_at(&mut h, 0).is_ok() && u32::from_le_bytes(h) == MAGIC)
}

pub fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// One record's parts (borrowed from the segment bytes).
pub struct RawRec<'a> {
    /// bytes of the whole record (header included)
    pub size: usize,
    pub root: H256,
    /// the BlockWrites encoding
    pub writes: &'a [u8],
    /// v2 only: the encoded old values and the raw block bytes
    pub v2: Option<(&'a [u8], &'a [u8])>,
}

/// The record at offset p: header, length and crc checked, parts split (not decoded).
pub fn raw_at(b: &[u8], p: usize) -> Option<RawRec<'_>> {
    if p + 12 > b.len() {
        return None;
    }
    let magic = u32::from_le_bytes(b[p..p + 4].try_into().unwrap());
    if magic != MAGIC && magic != MAGIC2 {
        return None;
    }
    let len = u32::from_le_bytes(b[p + 4..p + 8].try_into().unwrap()) as usize;
    if len < 32 || p + 12 + len > b.len() {
        return None;
    }
    let pl = &b[p + 12..p + 12 + len];
    if crc32c::crc32c(pl) != u32::from_le_bytes(b[p + 8..p + 12].try_into().unwrap()) {
        return None;
    }
    let root: H256 = pl[..32].try_into().unwrap();
    if magic == MAGIC {
        return Some(RawRec { size: 12 + len, root, writes: &pl[32..], v2: None });
    }
    let mut q = 32;
    let mut part = || -> Option<&[u8]> {
        let n = u32::from_le_bytes(pl.get(q..q + 4)?.try_into().unwrap()) as usize;
        let x = pl.get(q + 4..q + 4 + n)?;
        q += 4 + n;
        Some(x)
    };
    let (w, o, r) = (part()?, part()?, part()?);
    if q != len {
        return None;
    }
    Some(RawRec { size: 12 + len, root, writes: w, v2: Some((o, r)) })
}

fn rec_at(b: &[u8], p: usize) -> Option<(usize, H256, BlockWrites)> {
    let r = raw_at(b, p)?;
    let (w, used) = BlockWrites::decode(r.writes).ok()?;
    if used != r.writes.len() {
        return None;
    }
    Some((r.size, r.root, w))
}

/// Drops a segment's pages from the page cache (fadvise DONTNEED; clean pages only). The
/// replay at open reads every segment once; its pages would push hot base pages out.
pub fn drop_cache(path: &Path) {
    use std::os::fd::AsRawFd;
    if let Ok(f) = File::open(path) {
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }
}

/// Reads a segment: its records and the byte length of the good prefix. `last` allows a
/// torn tail.
pub fn read_segment(path: &Path, last: bool) -> Result<(Vec<(H256, BlockWrites)>, u64)> {
    let mut out = Vec::new();
    let good = scan_segment(path, last, |r, w| {
        out.push((r, w));
        Ok(())
    })?;
    Ok((out, good))
}

/// `read_segment` one record at a time: `f` gets each good record's root and writes in
/// order (decoded one by one, the old values and block bytes of v2 records are only
/// crc-checked); returns the byte length of the good prefix.
pub fn scan_segment(path: &Path, last: bool, f: impl FnMut(H256, BlockWrites) -> Result<()>) -> Result<u64> {
    scan_segment_timed(path, last, &mut 0.0, f)
}

/// `scan_segment` that adds the seconds of the file read to `read_s`.
pub fn scan_segment_timed(path: &Path, last: bool, read_s: &mut f64, mut f: impl FnMut(H256, BlockWrites) -> Result<()>) -> Result<u64> {
    let t = std::time::Instant::now();
    let b = std::fs::read(path)?;
    *read_s += t.elapsed().as_secs_f64();
    let mut p = 0;
    while p < b.len() {
        match rec_at(&b, p) {
            Some((n, r, w)) => {
                f(r, w)?;
                p += n;
            }
            None => {
                // a whole good record after the bad one = corruption, not a torn write
                for q in p + 1..b.len() {
                    if rec_at(&b, q).is_some() {
                        return corrupt(format!("log {}: bad record at {p} before a good one at {q}", path.display()));
                    }
                }
                if !last {
                    return corrupt(format!("log {}: bad record at {p} in an older segment", path.display()));
                }
                return Ok(p as u64);
            }
        }
    }
    Ok(p as u64)
}
