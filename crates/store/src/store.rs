//! Current state in Firewood or a flat base. Both use the same recovery and archive records.

mod scan;
mod wood;

use wood::{Seed, Wood};

use crate::base::{Base, Writer};
pub use crate::fold::FoldCache;
use crate::fold::{FoldIn, Hook, Run};
use crate::frontier::{Bound, Partial, Progress, Reader, Shared, Stage};
use crate::keccak::keccak256;
use crate::node::Hasher;
use crate::overlay::{AcctState, OvAcct, Overlay, View};
use crate::trie::{cut_of, depth_for, level_off, max_depth, CutTrie, OVER, SHALLOW_MAX};
use crate::types::*;
use crate::wal::{self, Wal};
use crate::writes::{AcctChange, BlockWrites};
use rayon::prelude::*;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

#[derive(Clone, Debug)]
pub struct Config {
    pub dir: PathBuf,
    /// coreth five-field account RLP (C-Chain: true)
    pub five_fields: bool,
    pub network_id: u64,
    /// how many (height, root) pairs stay readable
    pub roots_kept: usize,
    /// blocks per epoch: re-cuts and fold freezes happen only at epoch ends
    pub epoch: u64,
    /// archive mode: v2 log records (old values + raw block bytes), sealed log sections
    /// kept after a fold (each with a side index), and the section length guard
    pub archive: bool,
    /// archive mode: a section that reaches this many blocks is cut at the next epoch end
    /// (section_max + epoch must stay at or below archive::MAX_SECTION)
    pub section_max: u64,
    /// archive mode: a section that reaches this many blocks is cut at the next epoch end
    /// WITHOUT a fold (0: only folds and the guard cut); a fold also cuts
    pub section_every: u64,
    /// archive mode: sealed sections (and their indexes) at or below the committed base are
    /// moved here (another filesystem: copy, fsync, unlink); the db dir keeps everything a
    /// restart replays
    pub archive_dir: Option<PathBuf>,
    /// archive mode, the history trim: a sealed section at or below the base whose last block
    /// is more than this many seconds of block time older than the newest block is deleted
    /// (at a fold commit and at the start; u64::MAX: keep all)
    pub keep_s: u64,
    /// archive mode: the block time from a block's raw bytes (the history trim)
    pub time_of: crate::archive::TimeOf,
    /// memory gate: a fold is requested when the live overlay's estimated bytes reach this
    /// (0: off; `Store::live_bytes`)
    pub fold_mem: u64,
    /// log gate: a fold is requested when the log sections in the db dir above the base
    /// (sealed ones not yet passed by a fold, plus the open one) reach this many bytes
    /// (0: off; `Store::log_bytes`): the disk, which must also hold the fold's piece window
    /// (the old base is punched behind the frontier)
    pub fold_log: u64,
    /// daily trigger (`Store::daily_due`): the period in seconds (0: off; the node's
    /// `--fold-daily` sets 86400)
    pub fold_age: u64,
    /// restart replay: apply and root-check every logged block one by one (the old path:
    /// slow, names the first bad block); false = merge an epoch's writes, then one root
    /// update and check per epoch end and at the log's end
    pub replay_every_block: bool,
    /// the fold writes the new base in pieces of this many bytes: each piece is synced and
    /// recorded, then the reads below it move to the new file
    pub fold_piece: u64,
    /// the old base's blocks below a recorded piece are punched (freed) this long after the
    /// record (readers that started on the old side finish first)
    pub punch_delay_ms: u64,
    /// test hook at each fold step (crash tests)
    pub hook: Hook,
}

impl Config {
    pub fn new(dir: impl Into<PathBuf>) -> Config {
        Config { dir: dir.into(), five_fields: true, network_id: 1, roots_kept: 256, epoch: 64, archive: false, section_max: crate::archive::SECTION_GUARD, section_every: 0, archive_dir: None, keep_s: u64::MAX, time_of: Default::default(), fold_mem: 0, fold_log: 0, fold_age: 0, replay_every_block: false, fold_piece: 256 << 20, punch_delay_ms: 10_000, hook: Hook::default() }
    }
}

const MANIFEST: &str = "MANIFEST";

fn base_name(h: u64) -> String {
    format!("base-{h:020}.bin")
}
fn top_name(h: u64) -> String {
    format!("top-{h:020}.bin")
}
/// The base time sidecar of the base of block h: `height u64 | block time u64 | crc32c u32`.
/// Its own name prefix (not "base-" or "top-"): a binary without it leaves the file alone.
fn time_name(h: u64) -> String {
    format!("basetime-{h:020}")
}

/// Writes the base time sidecar of the base of block h (temp + fsync + rename + dir fsync).
/// The fold writes it before its first progress record, so it is durable before any
/// MANIFEST names that base.
pub(crate) fn write_base_time(dir: &Path, h: u64, t: u64) -> Result<()> {
    let mut b = h.to_le_bytes().to_vec();
    b.extend_from_slice(&t.to_le_bytes());
    let c = crc32c::crc32c(&b);
    b.extend_from_slice(&c.to_le_bytes());
    let tmp = dir.join("basetime.tmp");
    std::fs::write(&tmp, &b)?;
    std::fs::File::open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, dir.join(time_name(h)))?;
    wal::sync_dir(dir)
}

/// The recorded block time of the base of block h; None when there is no sidecar (a base
/// written before it existed, an import) or it is bad (one loud line).
pub fn read_base_time(dir: &Path, h: u64) -> Option<u64> {
    let b = std::fs::read(dir.join(time_name(h))).ok()?;
    let ok = b.len() == 20 && crc32c::crc32c(&b[..16]) == u32::from_le_bytes(b[16..].try_into().unwrap()) && u64::from_le_bytes(b[..8].try_into().unwrap()) == h;
    if !ok {
        eprintln!("BASE TIME {}: bad sidecar, base time unknown", dir.join(time_name(h)).display());
        return None;
    }
    Some(u64::from_le_bytes(b[8..16].try_into().unwrap()))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The frame count bound of a base with at most n slots: every frame but the last holds at
/// least 41 entries (an entry with its account marker is at most 99 bytes).
fn frames_bound(n: u64) -> u64 {
    n / 40 + 2
}

/// Writes MANIFEST = height u64 | crc32c (temp + fsync + rename + dir fsync).
pub fn write_manifest(dir: &Path, height: u64) -> Result<()> {
    let mut b = height.to_le_bytes().to_vec();
    let c = crc32c::crc32c(&b);
    b.extend_from_slice(&c.to_le_bytes());
    let tmp = dir.join("MANIFEST.tmp");
    std::fs::write(&tmp, &b)?;
    std::fs::File::open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, dir.join(MANIFEST))?;
    wal::sync_dir(dir)
}

/// The MANIFEST: a committed base (v1, 12 bytes), or a fold in progress over the committed
/// base (v2, `Progress`: the old base, the freeze height, the durable frontier).
enum Manifest {
    Base(u64),
    Fold(Box<Progress>),
}

fn read_manifest_any(dir: &Path) -> Result<Manifest> {
    let b = std::fs::read(dir.join(MANIFEST))?;
    if b.len() != 12 {
        return Ok(Manifest::Fold(Box::new(Progress::decode(&b)?)));
    }
    if crc32c::crc32c(&b[..8]) != u32::from_le_bytes(b[8..].try_into().unwrap()) {
        return corrupt("manifest crc");
    }
    Ok(Manifest::Base(u64::from_le_bytes(b[..8].try_into().unwrap())))
}

/// The committed base's height (during a fold: the old base).
fn read_manifest(dir: &Path) -> Result<u64> {
    Ok(match read_manifest_any(dir)? {
        Manifest::Base(h) => h,
        Manifest::Fold(p) => p.old,
    })
}

/// A fold is in progress in `dir` (MANIFEST v2): the old base may be punched, so a copy of the
/// directory (a live snapshot upload) must wait for the commit (MANIFEST back to 12 bytes).
pub fn fold_in_progress(dir: &Path) -> bool {
    std::fs::metadata(dir.join(MANIFEST)).is_ok_and(|m| m.len() != 12)
}

/// Writes the fold progress as the MANIFEST (temp + fsync + rename + dir fsync).
pub(crate) fn write_progress(dir: &Path, p: &Progress) -> Result<()> {
    let tmp = dir.join("MANIFEST.tmp");
    std::fs::write(&tmp, p.encode())?;
    std::fs::File::open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, dir.join(MANIFEST))?;
    wal::sync_dir(dir)
}

/// Writes the files of an empty state at `height` (root = EMPTY_ROOT).
pub fn create_empty(cfg: &Config, height: u64, block_hash: H256) -> Result<()> {
    std::fs::create_dir_all(&cfg.dir)?;
    let w = Writer::create(&cfg.dir.join(base_name(height)), 0)?;
    w.finish(cfg.five_fields, cfg.network_id, height, block_hash, EMPTY_ROOT)?;
    let acct = CutTrie { depth: 0, pos: vec![crate::node::Pos::EMPTY], memo: Default::default() };
    crate::top::write(&cfg.dir.join(top_name(height)), height, &EMPTY_ROOT, &acct, &HashMap::new())?;
    write_manifest(&cfg.dir, height)
}

/// Overlay memory estimate (`Store::live_bytes`), per entry, with the BTreeMap node overhead
/// (nodes of 11 entries at about 2/3 fill under random keys: about 1.5x the entry) and the
/// allocator's rounding. Calibrated against a counting allocator in tests/fold_memory.rs.
const SLOT_BYTES: u64 = 100; // (H256, H256) = 64 B entry
const ACCT_BYTES: u64 = (std::mem::size_of::<(H256, OvAcct)>() as u64) * 3 / 2;
const CODE_BYTES: u64 = 96; // hash map entry + Arc header

/// One loud line per failed index build, when it fails.
fn index_failed(n: &std::sync::atomic::AtomicU64, log: &Path, e: &Error) {
    n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    eprintln!("ARCHIVE INDEX FAILED: {}: {e} (a restart builds it again)", log.display());
}

/// Moves the sealed sections at or below `base` to the archive dir; a failure is one loud
/// line and the files stay in the db dir (the next commit or start tries again).
/// The history trim (`Config::keep_s`); a failure is one loud line (the files stay, the
/// next commit or start tries again).
fn trim_sections(n: &std::sync::atomic::AtomicU64, dir: &Path, adir: Option<&Path>, base: u64, newest: Option<u64>, keep_s: u64, tf: &crate::archive::TimeOf) {
    if keep_s == u64::MAX {
        return;
    }
    if let Err(e) = crate::archive::trim_sealed(dir, adir, base, newest, keep_s, tf) {
        n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        eprintln!("ARCHIVE TRIM FAILED in {}: {e} (sections kept, the node keeps running)", dir.display());
    }
}

fn move_sections(n: &std::sync::atomic::AtomicU64, dir: &Path, adir: &Path, base: u64) {
    match crate::archive::move_sealed(dir, adir, base) {
        Ok(0) => {}
        Ok(k) => println!("ARCHIVE MOVED {k} sealed sections at or below block {base} to {}", adir.display()),
        Err(e) => {
            n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            eprintln!("ARCHIVE MOVE FAILED to {}: {e} (sections kept in the db dir, the node keeps running)", adir.display());
        }
    }
}

struct FoldJob {
    height: u64,
    /// block time of the freeze block (the new base's time), if known
    time: Option<u64>,
    /// the merge in pieces (the frontier moving), then the new base opened (layout and index
    /// crc checked), on the same thread
    h: JoinHandle<Result<(Base, FoldCache)>>,
}

pub(crate) enum Backend {
    Flat(Reader),
    Firewood(Box<Wood>),
}

impl Backend {
    pub(crate) fn flat(&self) -> &Reader {
        match self {
            Self::Flat(r) => r,
            Self::Firewood(_) => panic!("flat base API on a Firewood store"),
        }
    }
}

pub struct Store {
    pub(crate) cfg: Config,
    /// every base read: the base, or during a fold the old and the new base split at the
    /// moving frontier
    pub(crate) backend: Backend,
    base_height: u64,
    pub(crate) acct: Arc<CutTrie>,
    pub(crate) tries: HashMap<H256, Arc<CutTrie>>,
    pub(crate) live: Overlay,
    pub(crate) frozen: Option<Arc<Overlay>>,
    pub(crate) height: u64,
    block_hash: H256,
    /// The speculative layer the public reads see (`set_head`); never persisted.
    pub(crate) head: Option<Arc<crate::spec::Spec>>,
    roots: VecDeque<(u64, H256)>,
    wal: Option<Wal>,
    settled: u64,
    fold_req: bool,
    fold: Option<FoldJob>,
    /// manifest write + old file deletion of the last committed fold (side thread)
    commit_job: Option<JoinHandle<Result<()>>>,
    pending: Option<u64>, // folded base height whose manifest waits for settle
    /// block time of the base's block (sidecar `basetime-<h>`); None = unknown
    base_time: Option<u64>,
    /// (height, block time) given by `set_block_time` for the next block
    next_time: Option<(u64, u64)>,
    /// block time of the last applied block, when given
    head_time: Option<u64>,
    /// `settled`, for the fold thread: it punches the old base only once the freeze height is
    /// settled (until then the old base stays whole, as the manifest's base did before)
    settled_at: Arc<std::sync::atomic::AtomicU64>,
    grow: BTreeSet<H256>,
    over: BTreeSet<H256>,
    acct_over: bool,
    /// archive mode: the old values of the block being applied (encoded, reused buffer)
    olds: Vec<u8>,
    /// archive mode: side index builds of sealed sections
    index_jobs: Vec<JoinHandle<Result<()>>>,
    /// archive mode: index builds and section moves that failed (each printed when it failed)
    archive_failed: Arc<std::sync::atomic::AtomicU64>,
    /// estimated heap bytes of the live and of the frozen overlay (`live_bytes`)
    live_bytes: u64,
    frozen_bytes: u64,
    /// the sealed log sections: (last block, bytes), the bytes as queued to the log thread
    /// (never read back from the file, which may still be behind its queue)
    sealed: Vec<(u64, u64)>,
    pub stats: Stats,
    /// the restart replay's breakdown (filled by `open`)
    pub replay: Replay,
    /// root update seconds (deep, shallow, account) and keys (accounts, deep slots), summed
    roots_t: [f64; 5],
}

/// Where the restart replay's time went (`Store::replay`; seconds, majflt = major page
/// faults of the process during the replay).
#[derive(Clone, Copy, Default, Debug)]
pub struct Replay {
    pub blocks: u64,
    /// full root updates (checked against the logged root): account-trie bounds and the end
    pub root_updates: u64,
    /// epoch ends that updated only the storages whose bounds passed, and those storages
    pub storage_updates: u64,
    pub storages: u64,
    /// section files read whole
    pub read_s: f64,
    /// record crc and writes decode (the scan minus the read and the per-record work)
    pub decode_s: f64,
    /// writes merged into the overlay
    pub merge_s: f64,
    /// storage roots (deep cut tries, shallow rehash) and the account trie
    pub deep_s: f64,
    pub shallow_s: f64,
    pub acct_s: f64,
    /// epoch end re-cuts
    pub epoch_s: f64,
    pub total_s: f64,
    pub majflt: u64,
    /// distinct accounts and dirty slots handed to the root updates
    pub accts: u64,
    pub slots: u64,
}

impl std::fmt::Display for Replay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "replay {} blocks {:.1} s: read {:.1} s, crc+decode {:.1} s, merge {:.1} s, root updates {} full + {} storage-only ({} storages): deep {:.1} s shallow {:.1} s account {:.1} s, epoch ends {:.1} s; {} accounts {} deep-trie slots updated, {} major faults",
            self.blocks, self.total_s, self.read_s, self.decode_s, self.merge_s, self.root_updates, self.storage_updates, self.storages, self.deep_s, self.shallow_s, self.acct_s, self.epoch_s, self.accts, self.slots, self.majflt
        )
    }
}

/// Major page faults of this process so far (/proc/self/stat field 12; 0 if unreadable).
pub fn majflt() -> u64 {
    std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|x| x.rsplit_once(')').map(|y| y.1.to_string()))
        .and_then(|x| x.split_whitespace().nth(9).and_then(|v| v.parse().ok()))
        .unwrap_or(0)
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub blocks: u64,
    pub folds: u64,
    pub recuts: u64,
    pub acct_recuts: u64,
    pub acct_depth: u8,
    /// last fold switch, ms on the block thread: join + root check, swap, manifest
    /// (old base, overlay and old files are released on a side thread)
    pub switch_ms: [f64; 3],
    /// last fold: hot bytes kept, old bytes punched, pieces, disk peak, time
    pub fold_cache: FoldCache,
}

/// What a start warm-up read (`Store::warm`).
#[derive(Clone, Copy, Default, Debug)]
pub struct Warm {
    /// distinct keys of the plan: accounts, slots, contracts
    pub accts: u64,
    pub slots: u64,
    pub contracts: u64,
    /// bytes planned and read: pass 1 (the keys and their codes), pass 2 (whole contracts)
    pub keys: (u64, u64),
    pub whole: (u64, u64),
    pub ms: f64,
}

/// Largest account count at which one over-full account cut deepens the account trie
/// (a full rebuild: about 0.2 s at this size on 4 cores).
pub const ACCT_RECUT_SYNC: u64 = 256 * 1024;

/// Keys whose roots wait for `Store::update_roots`: dirty slots per account, accounts whose
/// storage is recomputed whole (wiped), and every written account; `bounds` (restart replay)
/// tracks the re-cut thresholds while the updates wait.
#[derive(Default)]
struct Dirty {
    slots: HashMap<H256, HashSet<H256>>,
    rewrite: BTreeSet<H256>,
    accts: HashSet<H256>,
    bounds: Option<Bounds>,
}

/// Restart replay: upper bounds on the key counts the per-epoch path would see at an epoch
/// end, without hashing. A write can raise a count only when it makes a slot (account)
/// nonzero that was zero or not in the overlay; each such write adds one to its cut's bound
/// (counted from the cut trie's position counts, or the shallow storage count, as of that
/// trie's last update). While no bound passes a re-cut threshold (OVER per cut,
/// SHALLOW_MAX per shallow storage), no epoch end would re-cut anything, so the root updates
/// wait. A storage whose bound passes is updated and its re-cut decided at that epoch end
/// (as the per-epoch path would); an account-trie cut whose bound passes updates everything.
#[derive(Default)]
struct Bounds {
    st: HashMap<H256, StBound>,
    /// accounts whose storage bound passed (updated at the next epoch end)
    force: BTreeSet<H256>,
    /// raises per account-trie cut (at the account trie's depth)
    acct_add: HashMap<u64, u64>,
    acct_force: bool,
}

struct StBound {
    /// cut trie depth (0: shallow storage, `n0` keys at its last update)
    depth: u8,
    n0: u64,
    /// raises per cut (shallow: one entry, key 0)
    add: HashMap<u64, u64>,
}

pub(crate) fn no_tries() -> &'static HashMap<H256, Arc<CutTrie>> {
    static E: OnceLock<HashMap<H256, Arc<CutTrie>>> = OnceLock::new();
    E.get_or_init(HashMap::new)
}

impl Config {
    /// Incomplete or mixed directories must never trigger a flat snapshot import.
    pub fn is_firewood_dir(dir: &Path) -> Result<bool> {
        let mut wood = false;
        for name in ["checkpoint.json", "firewood", "firewood.db", "firewood.anchor", "code.bin", "code.delta"] {
            if dir.join(name).try_exists()? {
                wood = true;
                break;
            }
        }
        if wood && dir.join(MANIFEST).try_exists()? {
            return Err(Error::Invalid("mixed Firewood and flat database".into()));
        }
        Ok(wood)
    }

    /// Reopen from the flat base header or Firewood checkpoint without a snapshot file.
    pub fn existing(dir: impl Into<PathBuf>) -> Result<Config> {
        let mut c = Config::new(dir);
        if Self::is_firewood_dir(&c.dir)? {
            c.network_id = Seed::read(&c.dir)?.network_id;
            return Ok(c);
        }
        let h = crate::base::Header::read(&c.dir.join(base_name(read_manifest(&c.dir)?)))?;
        c.five_fields = h.five_fields;
        c.network_id = h.network_id;
        Ok(c)
    }
}

impl Store {
    fn init(cfg: Config, backend: Backend, bh: u64, block_hash: H256, root: H256, acct: CutTrie, tries: HashMap<H256, Arc<CutTrie>>) -> Self {
        Store {
            base_height: bh,
            height: bh,
            block_hash,
            roots: VecDeque::from([(bh, root)]),
            backend,
            acct: Arc::new(acct),
            tries,
            live: Overlay::default(),
            frozen: None,
            wal: None,
            settled: bh,
            fold_req: false,
            fold: None,
            commit_job: None,
            pending: None,
            base_time: read_base_time(&cfg.dir, bh),
            next_time: None,
            head_time: None,
            settled_at: Default::default(),
            grow: BTreeSet::new(),
            over: BTreeSet::new(),
            acct_over: false,
            olds: Vec::new(),
            index_jobs: Vec::new(),
            archive_failed: Default::default(),
            live_bytes: 0,
            frozen_bytes: 0,
            sealed: Vec::new(),
            stats: Stats::default(),
            replay: Replay::default(),
            roots_t: [0.0; 5],
            head: None,
            cfg,
        }
    }

    pub fn is_firewood(&self) -> bool {
        matches!(self.backend, Backend::Firewood(_))
    }

    pub(crate) fn wood(&self) -> Option<&Wood> {
        match &self.backend {
            Backend::Firewood(f) => Some(f),
            _ => None,
        }
    }

    /// Only flat stores have a base mapping and support the page-based prefetcher.
    pub fn flat_base(&self) -> Option<&Arc<Base>> {
        match &self.backend {
            Backend::Flat(r) => Some(&r.cur),
            _ => None,
        }
    }

    /// Opens current state and recovers the log. Every replayed
    /// block's root must equal the logged one.
    pub fn open(cfg: Config) -> Result<Store> {
        if cfg.epoch == 0 || cfg.roots_kept == 0 {
            return Err(Error::Invalid("epoch and roots_kept must be positive".into()));
        }
        if Config::is_firewood_dir(&cfg.dir)? {
            return Self::open_firewood(cfg);
        }
        let dir = cfg.dir.clone();
        let (bh, prog) = match read_manifest_any(&dir)? {
            Manifest::Base(h) => (h, None),
            Manifest::Fold(p) if p.stage == Stage::Complete => {
                // the fold finished and punched the whole old base: its new base is committed
                // now (checked, then named by a v1 manifest; the old files go below)
                let nb = Base::open(&dir.join(base_name(p.height)))?;
                let top = crate::top::read(&dir.join(top_name(p.height)))?;
                if nb.h.height != p.height || top.root != nb.h.state_root {
                    return corrupt("fold progress: the complete base does not match its top");
                }
                write_manifest(&dir, p.height)?;
                cfg.hook.at("committed at open");
                (p.height, None)
            }
            Manifest::Fold(p) => (p.old, Some(*p)),
        };
        let base = Arc::new(Base::open(&dir.join(base_name(bh)))?);
        if base.h.height != bh {
            return corrupt("base height differs from the manifest");
        }
        if base.h.five_fields != cfg.five_fields {
            return Err(Error::Invalid("five_fields differs from the base".into()));
        }
        let top = crate::top::read(&dir.join(top_name(bh)))?;
        if top.height != bh || top.root != base.h.state_root {
            return corrupt("top does not match the base");
        }
        // a fold in progress: the old base is punched below the recorded frontier (marked
        // gone: a read there is an error, never zeros), the new base serves the part below it
        let mut resume = None;
        if let Some(p) = &prog {
            let (a, f) = if p.front.all { base.punch_all() } else { base.punch_limits(&p.front.acct, &p.front.sa, &p.front.ss) };
            base.mark_gone(a, f);
            let path = dir.join(base_name(p.height));
            let part = Arc::new(Partial::new(&path, p.w.acap, p.w.frames_bound, p.height)?);
            let w = Writer::resume(&path, &p.w, part.clone(), true)?;
            resume = Some((Arc::new(Shared::new(part, p.front)), w));
        }
        for (k, t) in &top.tries {
            if prog.as_ref().is_some_and(|p| p.front.all || *k < p.front.acct) {
                continue; // below the frontier: the new base's record holds the freeze height's root
            }
            match base.account(k)? {
                Some(r) if r.storage_root == t.root() => {}
                _ => return corrupt("top: a storage trie root differs from its base account"),
            }
        }
        // stray files of an unfinished or uncommitted fold (a fold in progress keeps its new
        // base and sidecars)
        let mut keep_fold = vec![time_name(bh)];
        if let Some(p) = &prog {
            let path = dir.join(base_name(p.height));
            let (sp, ap) = crate::base::sidecars(&path);
            for x in [path, sp, ap] {
                keep_fold.push(x.file_name().unwrap().to_string_lossy().to_string());
            }
            keep_fold.push(time_name(p.height));
        }
        for e in std::fs::read_dir(&dir)? {
            let n = e?.file_name().to_string_lossy().to_string();
            let keep = n == base_name(bh) || n == top_name(bh) || keep_fold.contains(&n) || !(n.starts_with("base-") || n.starts_with("top-") || n.starts_with("basetime"));
            if !keep {
                let _ = std::fs::remove_file(dir.join(&n));
            }
        }
        let reader = Reader { cur: base.clone(), fold: resume.as_ref().map(|r| r.0.clone()) };
        let mut s = Store::init(cfg, Backend::Flat(reader), bh, base.h.block_hash, base.h.state_root, top.acct, top.tries);
        let segs = wal::segments(&dir)?;
        let nseg = segs.len();
        let mut last_good = None;
        let every = s.cfg.replay_every_block;
        // fast replay: the writes since the last root update (with the re-cut bounds), and the
        // last logged root
        let mut d = Dirty { bounds: Some(Bounds::default()), ..Default::default() };
        let mut want = s.roots[0].1;
        let mut bad: Option<(u64, H256, H256)> = None;
        let (t0, f0) = (std::time::Instant::now(), majflt());
        let mut rp = Replay::default();
        let mut scan_s = 0.0;
        let mut work_s = 0.0;
        // a fold in progress: blocks up to its freeze height f are merged without root work
        // (reads below the frontier see the new base, the state at f: only the root at f is
        // computed, when the overlay holds every write up to f; roots do not depend on the cut
        // tries' shapes, so skipping the re-cuts in between changes no root), then the
        // overlay is frozen as at the freeze, and the fold resumes
        let fold_f = prog.as_ref().map(|p| p.height);
        let mut fold_in: Option<FoldIn> = None;
        for (i, (first, path)) in segs.iter().enumerate() {
            let last = i + 1 == nseg;
            // a sealed segment wholly at or below the base (archive mode keeps them) is not read
            if !last && segs[i + 1].0 <= s.height + 1 {
                continue;
            }
            let mut j = 0;
            let ts = std::time::Instant::now();
            let good = wal::scan_segment_timed(path, last, &mut rp.read_s, |root, w| {
                if j == 0 && w.height != *first {
                    return corrupt("log: segment name and first record differ");
                }
                j += 1;
                if w.height <= s.height || bad.is_some() {
                    return Ok(());
                }
                if let Some(f) = fold_f.filter(|f| w.height <= *f) {
                    let tw = std::time::Instant::now();
                    if d.bounds.is_some() {
                        d = Dirty::default();
                    }
                    s.merge_writes(&w, false, &mut d)?;
                    s.height = w.height;
                    s.block_hash = w.block_hash;
                    s.push_root(w.height, root);
                    s.stats.blocks += 1;
                    rp.blocks += 1;
                    if w.height == f {
                        let got = s.update_roots(std::mem::replace(&mut d, Dirty { bounds: Some(Bounds::default()), ..Default::default() }), f)?;
                        rp.root_updates += 1;
                        if got != root {
                            return Err(Error::RootMismatch { what: format!("replay of a fold in progress at its freeze height {f}"), want: root, got });
                        }
                        s.epoch_end(got)?;
                        want = root;
                        let frozen = Arc::new(std::mem::take(&mut s.live));
                        s.frozen_bytes = std::mem::take(&mut s.live_bytes);
                        s.frozen = Some(frozen.clone());
                        fold_in = Some(FoldIn {
                            base: s.backend.flat().cur.clone(),
                            frozen,
                            acct: s.acct.clone(),
                            tries: s.tries.clone(),
                            height: f,
                            block_hash: s.block_hash,
                            root,
                            five_fields: s.cfg.five_fields,
                            network_id: s.cfg.network_id,
                            time: read_base_time(&dir, f),
                        });
                    }
                    work_s += tw.elapsed().as_secs_f64();
                    return Ok(());
                }
                if every {
                    let tw = std::time::Instant::now();
                    let got = s.apply_inner(&w, false);
                    work_s += tw.elapsed().as_secs_f64();
                    let got = got?;
                    if got != root {
                        return Err(Error::RootMismatch { what: format!("replay of block {}", w.height), want: root, got });
                    }
                    return Ok(());
                }
                let tw = std::time::Instant::now();
                s.merge_writes(&w, false, &mut d)?;
                s.height = w.height;
                s.block_hash = w.block_hash;
                s.push_root(w.height, root);
                s.stats.blocks += 1;
                rp.blocks += 1;
                want = root;
                rp.merge_s += tw.elapsed().as_secs_f64();
                let b = d.bounds.as_mut().unwrap();
                if w.height % s.cfg.epoch == 0 && b.acct_force {
                    // an account-trie cut may pass OVER: everything is updated and checked
                    let got = s.update_roots(std::mem::replace(&mut d, Dirty { bounds: Some(Bounds::default()), ..Default::default() }), w.height)?;
                    rp.root_updates += 1;
                    if got != root {
                        bad = Some((w.height, root, got));
                        return Ok(());
                    }
                    let te = std::time::Instant::now();
                    s.epoch_end(got)?;
                    rp.epoch_s += te.elapsed().as_secs_f64();
                } else if w.height % s.cfg.epoch == 0 && !b.force.is_empty() {
                    // storages that may pass a re-cut threshold: their roots now, their re-cut
                    // decided at this epoch end; the rest waits (the account trie too, so no
                    // account re-cut flag can be up here)
                    let force = std::mem::take(&mut b.force);
                    let (mut slots, mut rw) = (HashMap::new(), BTreeSet::new());
                    for k in &force {
                        b.st.remove(k);
                        if let Some(x) = d.slots.remove(k) {
                            slots.insert(*k, x);
                        }
                        if d.rewrite.remove(k) {
                            rw.insert(*k);
                        }
                    }
                    rp.storage_updates += 1;
                    rp.storages += force.len() as u64;
                    s.update_storage(slots, rw, w.height)?;
                    debug_assert!(!s.acct_over);
                    let te = std::time::Instant::now();
                    s.epoch_end(EMPTY_ROOT)?;
                    rp.epoch_s += te.elapsed().as_secs_f64();
                }
                work_s += tw.elapsed().as_secs_f64();
                Ok(())
            })?;
            scan_s += ts.elapsed().as_secs_f64();
            wal::drop_cache(path);
            if last {
                last_good = Some((path.clone(), *first, good));
            }
        }
        if let (Some(f), None) = (fold_f, &fold_in) {
            return corrupt(format!("fold progress: the log ends at {} before the freeze height {f}", s.height));
        }
        if !every && bad.is_none() && fold_f != Some(s.height) {
            let got = s.update_roots(d, s.height)?;
            rp.root_updates += 1;
            if got != want {
                bad = Some((s.height, want, got));
            }
        }
        let r = std::mem::take(&mut s.roots_t);
        (rp.deep_s, rp.shallow_s, rp.acct_s, rp.accts, rp.slots) = (r[0], r[1], r[2], r[3] as u64, r[4] as u64);
        rp.decode_s = scan_s - work_s - rp.read_s;
        rp.total_s = t0.elapsed().as_secs_f64();
        rp.majflt = majflt() - f0;
        if every {
            rp.blocks = s.stats.blocks;
            rp.root_updates = s.stats.blocks;
        }
        s.replay = rp;
        if let (Some((h, want, got)), true) = (bad, prog.is_some()) {
            // no per-block fallback: the old base is punched
            return Err(Error::RootMismatch { what: format!("replay of block {h} after a fold in progress"), want, got });
        }
        if let Some((h, want, got)) = bad {
            // the per-block replay names the first bad block (or, if it matches, the fast
            // replay is wrong and the node goes on with the per-block result)
            eprintln!("REPLAY MISMATCH at block {h}: logged root {} computed {}; replaying again block by block", crate::hex(&want), crate::hex(&got));
            let mut c = s.cfg.clone();
            drop(s);
            c.replay_every_block = true;
            let s = Store::open(c)?;
            eprintln!("REPLAY block by block matched every logged root: the fast replay is wrong (bug), the node goes on with the per-block result");
            return Ok(s);
        }
        s.settled = s.height;
        s.settled_at.store(s.height, std::sync::atomic::Ordering::Release);
        s.wal = Some(match last_good {
            Some((p, first, good)) => Wal::reopen(&p, first, good, s.height)?,
            None => Wal::create(&dir, s.height + 1)?,
        });
        if let (Some(p), Some((share, w)), Some(inp)) = (prog, resume, fold_in) {
            let at = match &p.stage {
                Stage::Merge(a, None) => format!("account {}", crate::hex(a)),
                Stage::Merge(a, Some(x)) => format!("account {} slot {}", crate::hex(a), crate::hex(x)),
                st => format!("{st:?}"),
            };
            println!("FOLD resumed at open: base of block {}, from {at} (frontier: {} accounts, {} frames on disk)", p.height, p.front.n_acct, p.front.n_frames);
            s.spawn_fold(inp, share, w, p.stage);
        }
        if s.cfg.archive {
            s.cfg.archive = false;
            s.set_archive(true)?;
        }
        s.count_sealed()?;
        Ok(s)
    }

    /// Turns archive mode on or off (see `Config::archive`). On: the limits are checked; an
    /// open section that holds old-format (v1) records or already reaches section_max is
    /// sealed first (a cut without a fold), so every archive section starts clean; every
    /// sealed section without a valid side index gets one on a side thread, and then the
    /// sealed sections at or below the base move to `archive_dir` when it is set.
    pub fn set_archive(&mut self, on: bool) -> Result<()> {
        if on && self.cfg.section_max + self.cfg.epoch > crate::archive::MAX_SECTION {
            return Err(Error::Invalid(format!("section_max {} + epoch {} over {} blocks", self.cfg.section_max, self.cfg.epoch, crate::archive::MAX_SECTION)));
        }
        let was = self.cfg.archive;
        self.cfg.archive = on;
        if on && !was {
            let w = self.wal.as_ref().unwrap();
            let n = self.height + 1 - w.first;
            if n > 0 {
                let v1 = wal::any_v1(&w.path)?;
                if v1 || n >= self.cfg.section_max {
                    println!("ARCHIVE CUT at start: open log section from {} holds {n} blocks{}: sealed, archive records start in a new section from {}", w.first, if v1 { " with old-format records (no history here)" } else { "" }, self.height + 1);
                    // The startup pass below owns every sealed index, including this one.
                    self.seal_section()?;
                }
            }
            let open = self.wal.as_ref().map(|w| w.first);
            let sealed: Vec<PathBuf> = wal::segments(&self.cfg.dir)?.into_iter().filter(|(f, _)| Some(*f) != open).map(|x| x.1).collect();
            let (failed, dir, adir, base) = (self.archive_failed.clone(), self.cfg.dir.clone(), self.cfg.archive_dir.clone(), self.base_height);
            let (keep_s, tf) = (self.cfg.keep_s, self.cfg.time_of.clone());
            let prior = std::mem::take(&mut self.index_jobs);
            self.index_jobs.push(std::thread::spawn(move || {
                // Re-enabling history can overlap jobs started before it was disabled.
                let mut r = Self::finish_index(prior);
                // the history trim first (no index is built for a section it deletes); the
                // newest block time is not known yet: the newest sealed section's stands in
                trim_sections(&failed, &dir, adir.as_deref(), base, None, keep_s, &tf);
                // every section is tried; the first error is returned (each printed at once)
                for p in sealed {
                    if !p.exists() {
                        continue; // moved to the archive dir meanwhile (a fold commit)
                    }
                    match wal::first_is_v1(&p) {
                        Ok(true) => {
                            println!("ARCHIVE SECTION {}: old format (written without archive mode): no index, no history here", p.display());
                            continue;
                        }
                        Ok(false) => {}
                        Err(e) => {
                            index_failed(&failed, &p, &e);
                            r = r.and(Err(e));
                            continue;
                        }
                    }
                    if let Err(e) = crate::archive::ensure_index(&p) {
                        index_failed(&failed, &p, &e);
                        r = r.and(Err(e));
                    }
                }
                if let Some(ad) = adir {
                    move_sections(&failed, &dir, &ad, base);
                }
                r
            }));
        }
        Ok(())
    }

    /// Archive mode layout (`Config::section_every`, `Config::archive_dir`); call before
    /// `set_archive(true)` so the start's moves use the archive dir.
    pub fn set_sections(&mut self, section_every: u64, archive_dir: Option<PathBuf>) {
        self.cfg.section_every = section_every;
        self.cfg.archive_dir = archive_dir;
    }

    /// Archive mode, the history trim (`Config::keep_s`, `Config::time_of`); call before
    /// `set_archive(true)` so the start trims too.
    pub fn set_history(&mut self, keep_s: u64, time_of: crate::archive::TimeOf) {
        self.cfg.keep_s = keep_s;
        self.cfg.time_of = time_of;
    }

    /// Archive-mode failures so far (index builds and section moves; each printed at once).
    pub fn archive_failures(&self) -> u64 {
        self.archive_failed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Waits for the running side index builds (tests and tools); the first error.
    pub fn wait_index(&mut self) -> Result<()> {
        Self::finish_index(std::mem::take(&mut self.index_jobs))
    }

    fn finish_index(jobs: Vec<JoinHandle<Result<()>>>) -> Result<()> {
        let mut r = Ok(());
        for j in jobs {
            let x = j.join().map_err(|_| Error::Invalid("index thread panicked".into())).and_then(|x| x);
            if r.is_ok() {
                r = x;
            }
        }
        r
    }

    /// Joins finished index builds (a failed one was printed by its thread when it failed).
    fn reap_index(&mut self) {
        let mut i = 0;
        while i < self.index_jobs.len() {
            if self.index_jobs[i].is_finished() {
                let j = self.index_jobs.swap_remove(i);
                if j.join().is_err() {
                    eprintln!("ARCHIVE INDEX FAILED: thread panicked (a restart builds it again)");
                }
            } else {
                i += 1;
            }
        }
    }

    /// Seals the open log section (synced) and starts the next one at height + 1; archive
    /// mode builds the sealed section's index on a side thread.
    /// The sealed sections in the db dir at open (their files are complete then: the log
    /// thread starts after this).
    fn count_sealed(&mut self) -> Result<()> {
        let segs = wal::segments(&self.cfg.dir)?;
        self.sealed = segs.windows(2).map(|p| (p[1].0 - 1, std::fs::metadata(&p[0].1).map(|m| m.len()).unwrap_or(0))).collect();
        Ok(())
    }

    /// Bytes of the log sections in the db dir above the base: what the log gate compares
    /// (`Config::fold_log`; for /metrics). Counted from what the store queued, not from the
    /// file sizes: the log thread writes behind the block thread, so a sealed file read
    /// right after its seal could still be short (an undercount that delays the gate).
    pub fn log_bytes(&self) -> u64 {
        let sealed: u64 = self.sealed.iter().filter(|x| x.0 > self.base_height).map(|x| x.1).sum();
        sealed + self.wal.as_ref().map(|w| w.bytes).unwrap_or(0)
    }

    /// Waits until the log thread wrote every queued record (tests compare file sizes).
    pub fn sync_log(&mut self) -> Result<()> {
        let h = self.height;
        self.wal.as_mut().map_or(Ok(()), |w| w.sync_wait(h))
    }

    /// The log gate (`Config::fold_log`, bytes; 0 = off).
    pub fn set_fold_log(&mut self, bytes: u64) {
        self.cfg.fold_log = bytes;
    }

    fn seal_section(&mut self) -> Result<Option<PathBuf>> {
        let w = self.wal.as_mut().unwrap();
        if w.first == self.height + 1 {
            return Ok(None); // empty open section: nothing to seal
        }
        // on the log thread: sync, then the next section (archive mode reads the sealed one
        // at once, so it waits)
        self.sealed.push((self.height, w.bytes));
        let sealed = w.seal(&self.cfg.dir, self.height, self.cfg.archive)?;
        if self.is_firewood() { self.seal_firewood(); }
        Ok(Some(sealed))
    }

    fn cut(&mut self) -> Result<()> {
        let Some(sealed) = self.seal_section()? else { return Ok(()) };
        if self.cfg.archive {
            self.reap_index();
            let failed = self.archive_failed.clone();
            self.index_jobs.push(std::thread::spawn(move || {
                if wal::first_is_v1(&sealed)? {
                    println!("ARCHIVE SECTION {}: old format (written without archive mode): no index, no history here", sealed.display());
                    return Ok(());
                }
                crate::archive::ensure_index(&sealed).inspect_err(|e| index_failed(&failed, &sealed, e))
            }));
        }
        Ok(())
    }

    pub fn archive(&self) -> bool {
        self.cfg.archive
    }

    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn root(&self) -> H256 {
        self.roots.back().unwrap().1
    }
    /// The root after block h, for the last `roots_kept` blocks.
    pub fn root_at(&self, h: u64) -> Option<H256> {
        let first = self.roots.front()?.0;
        if h < first {
            return None;
        }
        self.roots.get((h - first) as usize).map(|x| x.1)
    }
    pub fn base_height(&self) -> u64 {
        self.base_height
    }

    /// The fold's frontier while a fold runs (tests).
    pub fn frontier(&self) -> Option<Bound> {
        self.flat_base()?;
        self.backend.flat().share().map(|s| *s.bound())
    }

    /// The base reader and the frozen overlay (tests: reads on both sides of the frontier).
    /// Flat stores only. Use `at(None)` for current reads on either backend.
    pub fn reader(&self) -> (Reader, Option<Arc<Overlay>>) {
        (self.backend.flat().clone(), self.frozen.clone())
    }

    /// The overlays above `base()`, oldest first (frozen while a fold runs, then live): with
    /// `base()` they hold the persisted state at `height()` (a boot walk of the whole state).
    pub fn overlays(&self) -> [Option<&Overlay>; 2] {
        [self.frozen.as_deref(), Some(&self.live)]
    }

    fn view(&self) -> View<'_> {
        View { base: self.backend.flat(), layers: [self.frozen.as_deref(), Some(&self.live), None], tries: &self.tries, five_fields: self.cfg.five_fields }
    }

    /// The persisted state, or the head layer when one is set (`set_head`).
    pub fn account(&self, addr: &Address) -> Result<Option<Account>> {
        self.at(self.head.as_deref()).account(addr)
    }
    pub fn account_hashed(&self, k: &H256) -> Result<Option<Account>> {
        self.at(self.head.as_deref()).account_hashed(k)
    }
    pub fn storage(&self, addr: &Address, slot: &H256) -> Result<H256> {
        self.at(self.head.as_deref()).storage(addr, slot)
    }
    pub fn storage_hashed(&self, a: &H256, s: &H256) -> Result<H256> {
        self.at(self.head.as_deref()).storage_hashed(a, s)
    }
    pub fn code(&self, code_hash: &H256) -> Result<Option<Arc<[u8]>>> {
        self.at(self.head.as_deref()).code(code_hash)
    }
    /// The account's storage root (current state).
    pub fn storage_root_hashed(&self, a: &H256) -> Result<H256> {
        self.at(self.head.as_deref()).storage_root_hashed(a)
    }
    /// The hash of the last applied block (persisted).
    pub fn block_hash(&self) -> H256 {
        self.block_hash
    }

    /// Applies block `height() + 1`, computes its root, appends it to the log.
    pub fn apply_block(&mut self, w: &BlockWrites) -> Result<H256> {
        self.apply_block_raw(w, &[])
    }

    /// `apply_block` with the raw block bytes, which archive mode keeps in the log record.
    pub fn apply_block_raw(&mut self, w: &BlockWrites, raw: &[u8]) -> Result<H256> {
        self.apply_final(w, raw, None)
    }

    /// For a previously rooted layer, Firewood can check the proposal before any durable write.
    /// A root mismatch is fatal on either backend. The flat trie mutates in place.
    pub fn apply_final(&mut self, w: &BlockWrites, raw: &[u8], expected: Option<H256>) -> Result<H256> {
        let Some(wal) = self.wal.as_ref() else {
            return Err(Error::Invalid("store has no log".into()));
        };
        let arch = self.cfg.archive;
        if arch && w.height >= wal.first + crate::archive::MAX_SECTION {
            return Err(Error::Invalid(format!("block {}: log section from {} would pass {} blocks", w.height, wal.first, crate::archive::MAX_SECTION)));
        }
        if self.is_firewood() {
            return self.apply_firewood(w, raw, expected);
        }
        let root = self.apply_inner(w, arch)?;
        if let Some(want) = expected {
            if root != want {
                return Err(Error::RootMismatch { what: format!("layer at {}", w.height), want, got: root });
            }
        }
        self.head_time = self.next_time.take().filter(|x| x.0 == w.height).map(|x| x.1);
        let wal = self.wal.as_mut().unwrap();
        if arch {
            wal.append_v2(&root, w, &self.olds, raw)?;
        } else {
            wal.append(&root, w)?;
        }
        if arch && self.height % self.cfg.epoch == 0 && self.height + 1 - wal.first >= self.cfg.section_max {
            let first = wal.first;
            println!("ARCHIVE GUARD: log section from {first} holds {} blocks (limit {}) without a cut: waiting for the running fold, then cutting", self.height + 1 - first, self.cfg.section_max);
            if self.fold.is_some() {
                self.poll_fold(true)?;
            }
            if self.pending.is_none() {
                self.freeze()?;
            } else {
                // the last fold's base waits for settle: a cut without a fold (archive mode
                // keeps every log section, so no log is deleted at that base's commit)
                self.cut()?;
            }
            return Ok(root);
        }
        if self.cfg.fold_mem > 0 && self.live_bytes >= self.cfg.fold_mem && !self.fold_req {
            self.request_fold_by("mem");
        }
        if self.cfg.fold_log > 0 && self.log_bytes() >= self.cfg.fold_log && !self.fold_req {
            self.request_fold_by("log");
        }
        if self.cfg.fold_age > 0 && !self.fold_req && self.fold.is_none() && self.pending.is_none() && self.head_time.is_some_and(|t| self.daily_due(t, unix_now())) {
            self.request_fold_by("daily");
        }
        if self.height % self.cfg.epoch == 0 && self.fold_req && self.fold.is_none() && self.pending.is_none() {
            self.freeze()?;
            return Ok(root);
        }
        // a scheduled section cut without a fold (archive mode keeps every section)
        let wal = self.wal.as_ref().unwrap();
        if arch && self.cfg.section_every > 0 && self.height % self.cfg.epoch == 0 && self.height + 1 - wal.first >= self.cfg.section_every {
            self.cut()?;
        }
        Ok(root)
    }

    /// `olds`: the old value of every written key goes to `self.olds` (archive mode).
    fn apply_inner(&mut self, w: &BlockWrites, olds: bool) -> Result<H256> {
        let mut d = Dirty::default();
        self.merge_writes(w, olds, &mut d)?;
        let root = self.update_roots(d, w.height)?;
        let prof = crate::knob::on("prof");
        let t_ep = std::time::Instant::now();
        self.height = w.height;
        self.block_hash = w.block_hash;
        if w.height % self.cfg.epoch == 0 {
            self.epoch_end(root)?;
        }
        if prof {
            crate::knob::add(4, t_ep.elapsed().as_nanos() as u64);
        }
        self.push_root(w.height, root);
        self.stats.blocks += 1;
        Ok(root)
    }

    fn push_root(&mut self, h: u64, root: H256) {
        self.roots.push_back((h, root));
        while self.roots.len() > self.cfg.roots_kept {
            self.roots.pop_front();
        }
    }

    /// The overlay part of a block: its writes go into the live overlay (and the byte
    /// counter); the keys whose roots must be recomputed go into `d`, which may already hold
    /// earlier blocks' keys (the restart replay merges a whole epoch before `update_roots`).
    fn merge_writes(&mut self, w: &BlockWrites, olds: bool, d: &mut Dirty) -> Result<()> {
        if w.height != self.height + 1 {
            return Err(Error::Invalid(format!("block {} after {}", w.height, self.height)));
        }
        for (h, c) in &w.codes {
            if keccak256(c) != *h {
                return Err(Error::Invalid("code hash".into()));
            }
        }
        let Dirty { slots: dirty_slots, rewrite, accts: acct_dirty, bounds } = d;
        self.olds.clear();
        for a in &w.accounts {
            let wipe = matches!(a.change, AcctChange::Delete) || a.wipe_storage;
            if let Some(b) = bounds.as_mut() {
                if wipe {
                    b.st.insert(a.key, StBound { depth: 0, n0: 0, add: HashMap::new() });
                } else if !a.slots.is_empty() && !b.st.contains_key(&a.key) {
                    // the storage as of its last update (no write since): its trie, its
                    // computed count, or the count below the overlay
                    let sb = match self.tries.get(&a.key) {
                        Some(t) => StBound { depth: t.depth, n0: 0, add: HashMap::new() },
                        None => {
                            let n0 = match self.live.accts.get(&a.key).and_then(|x| x.sroot) {
                                Some((_, n)) => n,
                                None => self.view().slots_range(&a.key, &[0; 32], None)?.len() as u64,
                            };
                            StBound { depth: 0, n0, add: HashMap::new() }
                        }
                    };
                    b.st.insert(a.key, sb);
                }
            }
            if olds && wipe {
                // the storage a wipe drops (a second read, only on a wipe)
                let v = View { base: self.backend.flat(), layers: [self.frozen.as_deref(), Some(&self.live), None], tries: no_tries(), five_fields: self.cfg.five_fields };
                let gone = v.slots_range(&a.key, &[0; 32], None)?;
                crate::archive::put_acct_old(&mut self.olds, a, &self.live, self.frozen.as_deref(), self.backend.flat())?;
                crate::archive::put_wiped(&mut self.olds, &gone);
            } else if olds {
                crate::archive::put_acct_old(&mut self.olds, a, &self.live, self.frozen.as_deref(), self.backend.flat())?;
                crate::archive::put_wiped(&mut self.olds, &[]);
            }
            let mut vacant = false;
            let e = match self.live.accts.entry(a.key) {
                std::collections::btree_map::Entry::Occupied(x) => x.into_mut(),
                std::collections::btree_map::Entry::Vacant(x) => {
                    self.live_bytes += ACCT_BYTES;
                    vacant = true;
                    x.insert(OvAcct::default())
                }
            };
            acct_dirty.insert(a.key);
            if let Some(b) = bounds.as_mut() {
                // an account that may be new (not in the overlay, or deleted in it)
                if !matches!(a.change, AcctChange::Delete) && (vacant || e.state == AcctState::Deleted) {
                    let dd = self.acct.depth;
                    let c = cut_of(&a.key, dd);
                    let n = b.acct_add.entry(c).or_insert(0);
                    *n += 1;
                    if self.acct.pos[level_off(dd as usize) + c as usize].count + *n > OVER {
                        b.acct_force = true;
                    }
                }
            }
            match a.change {
                AcctChange::Set(x) => e.state = AcctState::Set(x),
                AcctChange::Delete => e.state = AcctState::Deleted,
                AcctChange::None => {}
            }
            if wipe {
                e.wiped = true;
                self.live_bytes = self.live_bytes.saturating_sub(e.slots.len() as u64 * SLOT_BYTES);
                e.slots.clear();
                e.sroot = Some((EMPTY_ROOT, 0));
                self.tries.remove(&a.key);
                self.grow.remove(&a.key);
                self.over.remove(&a.key);
                dirty_slots.remove(&a.key);
                rewrite.insert(a.key);
            }
            if matches!(a.change, AcctChange::Delete) {
                continue;
            }
            if !a.slots.is_empty() {
                let d = dirty_slots.entry(a.key).or_default();
                let mut sb = bounds.as_mut().map(|b| (b.st.get_mut(&a.key).unwrap(), &mut b.force));
                for (k, v) in &a.slots {
                    let prev = e.slots.insert(*k, *v);
                    if prev.is_none() {
                        self.live_bytes += SLOT_BYTES;
                    }
                    if let Some((sb, force)) = sb.as_mut() {
                        if *v != [0; 32] && prev.is_none_or(|x| x == [0; 32]) {
                            let c = if sb.depth > 0 { cut_of(k, sb.depth) } else { 0 };
                            let n = sb.add.entry(c).or_insert(0);
                            *n += 1;
                            let at = match self.tries.get(&a.key) {
                                Some(t) if sb.depth > 0 => t.pos[level_off(sb.depth as usize) + c as usize].count,
                                _ => sb.n0,
                            };
                            if at + *n > if sb.depth > 0 { OVER } else { SHALLOW_MAX } {
                                force.insert(a.key);
                            }
                        }
                    }
                    if olds {
                        // in hand when the live overlay has it; else the frozen overlay or the base
                        let old = match prev {
                            Some(x) => x,
                            None if e.wiped => [0; 32],
                            None => crate::archive::below_slot(self.frozen.as_deref(), self.backend.flat(), &a.key, k)?,
                        };
                        self.olds.extend_from_slice(&old);
                    }
                    d.insert(*k);
                }
            }
        }
        for (h, c) in &w.codes {
            if let std::collections::hash_map::Entry::Vacant(x) = self.live.codes.entry(*h) {
                self.live_bytes += CODE_BYTES + c.len() as u64;
                x.insert(Arc::from(&c[..]));
            }
        }
        Ok(())
    }

    /// The root part: the storage roots of the accounts in `d`, then the account trie, with
    /// `now` as the memos' use stamp. Returns the state root (height and epoch end are the
    /// caller's).
    fn update_roots(&mut self, d: Dirty, now: u64) -> Result<H256> {
        let Dirty { slots, rewrite, accts, .. } = d;
        self.update_storage(slots, rewrite, now)?;
        let mut acct_dirty: Vec<H256> = accts.into_iter().collect();
        acct_dirty.sort_unstable();
        let t_ac = std::time::Instant::now();
        // account trie
        let mut acct = std::mem::replace(&mut self.acct, Arc::new(CutTrie { depth: 0, pos: vec![], memo: Default::default() }));
        let most = {
            let v = self.view();
            Arc::make_mut(&mut acct).update_keys(&v, &mut Hasher::default(), &acct_dirty, now)
        };
        self.acct = acct;
        if most? > OVER {
            self.acct_over = true;
        }
        let root = self.acct.root();
        if crate::knob::on("prof") {
            crate::knob::add(3, t_ac.elapsed().as_nanos() as u64);
        }
        self.roots_t[2] += t_ac.elapsed().as_secs_f64();
        self.roots_t[3] += acct_dirty.len() as f64;
        Ok(root)
    }

    /// The storage roots of the accounts with dirty slots or a wiped storage (the cut tries'
    /// `over` and the shallow storages' `grow` flags for the next epoch end).
    fn update_storage(&mut self, dirty_slots: HashMap<H256, HashSet<H256>>, rewrite: BTreeSet<H256>, now: u64) -> Result<()> {
        // storage roots: tries with a cut trie update their dirty cuts; the rest rehash whole
        // (a rewritten account has no cut trie, so one with dirty slots is shallow already)
        let mut deep: Vec<(H256, Arc<CutTrie>, Vec<H256>)> = Vec::new();
        let mut shallow: Vec<H256> = Vec::new();
        for k in rewrite {
            if !dirty_slots.contains_key(&k) && matches!(self.live.accts[&k].state, AcctState::Set(_) | AcctState::Untouched) {
                shallow.push(k);
            }
        }
        for (k, slots) in dirty_slots {
            if let Some(t) = self.tries.remove(&k) {
                let mut slots: Vec<H256> = slots.into_iter().collect();
                slots.sort_unstable();
                deep.push((k, t, slots));
            } else {
                shallow.push(k);
            }
        }
        let prof = crate::knob::on("prof");
        let t_st = std::time::Instant::now();
        let t_sh;
        let nslots: usize = deep.iter().map(|x| x.2.len()).sum();
        let (deep_res, shallow_res) = {
            let v = View { base: self.backend.flat(), layers: [self.frozen.as_deref(), Some(&self.live), None], tries: no_tries(), five_fields: self.cfg.five_fields };
            let small = crate::knob::on("seqsmall");
            let deep_one = |(k, t, slots): &mut (H256, Arc<CutTrie>, Vec<H256>)| {
                let src = v.storage_source(k);
                Arc::make_mut(t).update_keys(&src, &mut Hasher::default(), slots, now)
            };
            let deep_res: Vec<Result<u64>> = if small && deep.len() < 2 {
                deep.iter_mut().map(deep_one).collect()
            } else {
                deep.par_iter_mut().map(deep_one).collect()
            };
            t_sh = std::time::Instant::now();
            let shallow_one = |h: &mut Hasher, k: &H256| -> Result<(H256, crate::node::Pos)> {
                    let kv = v.slots_range(k, &[0; 32], None)?;
                    let keys: Vec<H256> = kv.iter().map(|x| x.0).collect();
                    let mut vals = Vec::with_capacity(kv.len() * 34);
                    let mut ends = Vec::with_capacity(kv.len());
                    for (_, x) in &kv {
                        storage_leaf(&mut vals, x);
                        ends.push(vals.len());
                    }
                    let mut vs = Vec::with_capacity(ends.len());
                    let mut s = 0;
                    for e in ends {
                        vs.push(&vals[s..e]);
                        s = e;
                    }
                    Ok((*k, h.range(&keys, &vs, 0)))
            };
            if prof {
                crate::knob::add(1, t_sh.duration_since(t_st).as_nanos() as u64);
            }
            let shallow_res: Vec<Result<(H256, crate::node::Pos)>> = if small && shallow.len() < 64 {
                let mut h = Hasher::default();
                shallow.iter().map(|k| shallow_one(&mut h, k)).collect()
            } else {
                shallow.par_iter().map_init(Hasher::default, |h, k| shallow_one(h, k)).collect()
            };
            if prof {
                crate::knob::add(2, t_sh.elapsed().as_nanos() as u64);
                crate::knob::add(5, deep.len() as u64);
                crate::knob::add(6, shallow.len() as u64);
                crate::knob::add(7, shallow_res.iter().filter_map(|r| r.as_ref().ok()).map(|x| x.1.count).sum());
            }
            (deep_res, shallow_res)
        };
        for ((k, t, _), most) in deep.into_iter().zip(deep_res) {
            if most? > OVER {
                self.over.insert(k);
            }
            self.live.accts.get_mut(&k).unwrap().sroot = Some((t.root(), t.count()));
            self.tries.insert(k, t);
        }
        for r in shallow_res {
            let (k, p) = r?;
            if p.count > SHALLOW_MAX {
                self.grow.insert(k);
            }
            self.live.accts.get_mut(&k).unwrap().sroot = Some((p.root_hash(), p.count));
        }
        let r = &mut self.roots_t;
        r[0] += t_sh.duration_since(t_st).as_secs_f64();
        r[1] += t_sh.elapsed().as_secs_f64();
        r[4] += nslots as f64;
        Ok(())
    }

    /// Re-cuts at an epoch end: storage tries that outgrew SHALLOW_MAX get a cut trie; a
    /// trie with a cut over OVER keys goes one level deeper (capped). Roots must not change.
    fn epoch_end(&mut self, root: H256) -> Result<()> {
        // memos not used during the last epoch go
        let oldest = self.height.saturating_sub(self.cfg.epoch);
        if let Some(t) = Arc::get_mut(&mut self.acct) {
            t.sweep(oldest);
        }
        for t in self.tries.values_mut() {
            if !t.memo.is_empty() {
                if let Some(t) = Arc::get_mut(t) {
                    t.sweep(oldest);
                }
            }
        }
        let grow = std::mem::take(&mut self.grow);
        let over = std::mem::take(&mut self.over);
        let mut todo: Vec<(H256, u8)> = Vec::new();
        for k in grow {
            if self.tries.contains_key(&k) {
                continue;
            }
            let n = self.live.accts.get(&k).and_then(|x| x.sroot).map(|x| x.1).unwrap_or(0);
            let d = depth_for(n);
            if d > 0 {
                todo.push((k, d));
            }
        }
        for k in over {
            if let Some(t) = self.tries.get(&k) {
                let n = t.count();
                let d = depth_for(n).max(t.depth + 1).min(max_depth(n));
                if d > t.depth {
                    todo.push((k, d));
                }
            }
        }
        let built: Vec<Result<(H256, CutTrie)>> = {
            let v = View { base: self.backend.flat(), layers: [self.frozen.as_deref(), Some(&self.live), None], tries: no_tries(), five_fields: self.cfg.five_fields };
            todo.par_iter()
                .map(|(k, d)| {
                    let src = v.storage_source(k);
                    Ok((*k, CutTrie::build(&src, *d, &mut Hasher::default())?))
                })
                .collect()
        };
        for b in built {
            let (k, t) = b?;
            let want = self.live.accts.get(&k).and_then(|x| x.sroot).map(|x| x.0).unwrap_or_else(|| self.tries.get(&k).map(|t| t.root()).unwrap_or(EMPTY_ROOT));
            if t.root() != want {
                return Err(Error::RootMismatch { what: "storage re-cut".into(), want, got: t.root() });
            }
            self.tries.insert(k, Arc::new(t));
            self.stats.recuts += 1;
        }
        if std::mem::take(&mut self.acct_over) {
            // A re-cut rebuilds the whole account trie inside this block (0.7 us per account on
            // 4 cores, measured: 1.4 s at 2M, about a minute at mainnet's 93.5M). One over-full
            // cut is cheap to grind (2,048 keys under a 20-bit prefix), so above ACCT_RECUT_SYNC
            // accounts only real growth (depth_for) re-cuts; the over-full cut is served by its
            // memos meanwhile.
            let n = self.acct.count();
            let d = if n <= ACCT_RECUT_SYNC { depth_for(n).max(self.acct.depth + 1) } else { depth_for(n) }.min(max_depth(n));
            if d > self.acct.depth {
                let t = CutTrie::build(&self.view(), d, &mut Hasher::default())?;
                if t.root() != root {
                    return Err(Error::RootMismatch { what: "account re-cut".into(), want: root, got: t.root() });
                }
                self.acct = Arc::new(t);
                self.stats.recuts += 1;
                self.stats.acct_recuts += 1;
                self.stats.acct_depth = d;
            }
        }
        Ok(())
    }

    /// The daily trigger for the block just applied, of block time t, at wall clock `now`:
    /// (a) the block is recent (now - t < period: a node catching up on old blocks does not
    /// fold) and (b) t - the base's block time >= period (block times only). An unknown base
    /// time (a base without a sidecar) counts as old: the first recent block folds.
    pub fn daily_due(&self, t: u64, now: u64) -> bool {
        let p = self.cfg.fold_age;
        p > 0 && self.base_time.is_none_or(|b| t.saturating_sub(b) >= p) && now.saturating_sub(t) < p
    }

    /// The daily trigger's period in seconds (`Config::fold_age`; 0 = off).
    pub fn set_fold_age(&mut self, secs: u64) {
        self.cfg.fold_age = secs;
    }

    /// The block time (unix seconds) of block `height`, given before its `apply_block`: the
    /// daily trigger reads it, and a fold frozen at that block records it as the base time.
    pub fn set_block_time(&mut self, height: u64, time: u64) {
        self.next_time = Some((height, time));
    }

    /// The recorded block time of the committed base's block (None: unknown).
    pub fn base_time(&self) -> Option<u64> {
        self.base_time
    }

    /// Asks for a fold: the overlay is frozen at the next epoch end and merged on a side thread.
    pub fn request_fold(&mut self) {
        self.fold_req = !self.is_firewood();
    }

    /// The node's fold request with its trigger ("mem", "log", "daily", "every", "file"): one log line. No
    /// second request while one waits for the epoch end, a fold runs, or a folded base waits
    /// for its commit (returns false, no line).
    pub fn request_fold_by(&mut self, trigger: &str) -> bool {
        if self.is_firewood() || self.fold_req || self.fold.is_some() || self.pending.is_some() {
            return false;
        }
        self.fold_req = true;
        if crate::base::alog::arm() {
            println!("ACCESS LOG armed: fold requested after block {}", self.height);
        }
        println!("FOLD requested after block {}: trigger {trigger}, overlay {} MB (live {} accounts, gate {} MB), log above the base {} MB (gate {} MB)", self.height, self.live_bytes >> 20, self.live.accts.len(), self.cfg.fold_mem >> 20, self.log_bytes() >> 20, self.cfg.fold_log >> 20);
        true
    }

    /// The memory gate (`Config::fold_mem`, bytes; 0 = off).
    pub fn set_fold_mem(&mut self, bytes: u64) {
        self.cfg.fold_mem = bytes;
    }

    /// Estimated heap bytes of the overlay above the base: the live overlay plus, while a
    /// fold runs, the frozen one (for /metrics).
    pub fn overlay_bytes(&self) -> u64 {
        self.live_bytes + self.frozen_bytes
    }

    /// Estimated heap bytes of the live overlay (what the memory gate compares).
    pub fn live_bytes(&self) -> u64 {
        self.live_bytes
    }

    /// A fold request waits for the epoch end.
    pub fn fold_requested(&self) -> bool {
        self.fold_req
    }

    /// Folds switched since the store opened (for /metrics).
    pub fn fold_count(&self) -> u64 {
        self.stats.folds
    }

    fn freeze(&mut self) -> Result<()> {
        // the last commit's manifest write is done before the progress record replaces it
        self.join_commit()?;
        self.fold_req = false;
        let f = self.height;
        let frozen = Arc::new(std::mem::take(&mut self.live));
        self.frozen_bytes = std::mem::take(&mut self.live_bytes);
        self.frozen = Some(frozen.clone());
        self.cut()?;
        let old = self.backend.flat().cur.clone();
        let path = self.cfg.dir.join(base_name(f));
        let acap = old.h.n_accounts + frozen.accts.len() as u64;
        let nslots: u64 = frozen.accts.values().map(|x| x.slots.len() as u64).sum();
        let frames_bound = frames_bound(old.h.n_slots + nslots);
        let part = Arc::new(Partial::new(&path, acap, frames_bound, f)?);
        // the cache moves with the frontier: a new page stays cached when its source was
        let w = Writer::create_fold(&path, acap, part.clone(), true)?;
        let share = Arc::new(Shared::new(part, Bound::NONE));
        let Backend::Flat(reader) = &mut self.backend else { unreachable!() };
        reader.fold = Some(share.clone());
        let inp = FoldIn {
            base: old,
            frozen,
            acct: self.acct.clone(),
            tries: self.tries.clone(),
            height: f,
            block_hash: self.block_hash,
            root: self.root(),
            five_fields: self.cfg.five_fields,
            network_id: self.cfg.network_id,
            time: self.head_time,
        };
        self.spawn_fold(inp, share, w, Stage::Merge([0; 32], None));
        Ok(())
    }

    fn spawn_fold(&mut self, inp: FoldIn, share: Arc<Shared>, w: Writer, stage: Stage) {
        let f = inp.height;
        let time = inp.time;
        let dir = self.cfg.dir.clone();
        let r = Run {
            inp,
            share,
            stage,
            old: self.base_height,
            path: dir.join(base_name(f)),
            top_path: dir.join(top_name(f)),
            dir,
            piece: self.cfg.fold_piece.max(1),
            punch_delay: std::time::Duration::from_millis(self.cfg.punch_delay_ms),
            hook: self.cfg.hook.clone(),
            durable: self.wal.as_ref().unwrap().durable_arc(),
            settled: self.settled_at.clone(),
        };
        let h = std::thread::spawn(move || {
            // the fold's reads are not the working set
            crate::base::quiet_thread();
            crate::base::background_thread();
            crate::fold::run(r, w)
        });
        self.fold = Some(FoldJob { height: f, time, h });
    }

    /// Between blocks: switches to a finished fold's base (wait = block until it finishes).
    /// Returns true when a switch happened.
    pub fn poll_fold(&mut self, wait: bool) -> Result<bool> {
        if self.is_firewood() { return Ok(false); }
        crate::base::alog::poll(&self.cfg.dir);
        let done = self.fold.as_ref().is_some_and(|j| j.h.is_finished());
        if !(done || wait && self.fold.is_some()) {
            return Ok(false);
        }
        let t0 = std::time::Instant::now();
        let j = self.fold.take().unwrap();
        let (nb, fc) = j.h.join().map_err(|_| Error::Invalid("fold thread panicked".into()))??;
        self.stats.fold_cache = fc;
        if let Some(r) = self.root_at(j.height) {
            if nb.h.state_root != r {
                return corrupt("folded base root differs");
            }
        }
        let t1 = std::time::Instant::now();
        // the old base (a 19 GB mapping on Fuji) and the frozen overlay are released on a
        // side thread: munmap and freeing millions of entries take seconds
        let Backend::Flat(reader) = &mut self.backend else { unreachable!() };
        let old = (std::mem::replace(reader, Reader::new(Arc::new(nb))), self.frozen.take());
        // only the live overlay (the blocks after the freeze) stays above the new base
        self.frozen_bytes = 0;
        std::thread::spawn(move || {
            let (r, o) = old;
            drop(o);
            let Reader { cur, fold } = r;
            drop(fold);
            if let Ok(b) = Arc::try_unwrap(cur) {
                b.release_pages();
            }
        });
        self.base_height = j.height;
        self.base_time = j.time;
        self.sealed.retain(|x| x.0 > j.height);
        self.pending = Some(j.height);
        self.stats.folds += 1;
        crate::base::alog::switched();
        let t2 = std::time::Instant::now();
        self.commit_pending()?;
        // switch_ms[2]: the commit (manifest + unlink are on a side thread)
        let ms = |a: std::time::Instant, b: std::time::Instant| (b - a).as_secs_f64() * 1e3;
        self.stats.switch_ms = [ms(t0, t1), ms(t1, t2), ms(t2, std::time::Instant::now())];
        Ok(true)
    }

    /// SAE reports block h settled: the log is synced, and a folded base at or below h
    /// becomes the manifest's.
    pub fn settle(&mut self, h: u64) -> Result<()> {
        let h = h.min(self.height);
        if h > self.settled && !self.is_firewood() {
            if let Some(w) = self.wal.as_mut() {
                w.request_sync(self.height)?;
            }
        }
        self.settled = self.settled.max(h);
        if self.is_firewood() {
            return self.checkpoint_firewood();
        }
        self.settled_at.fetch_max(self.durable_settled(), std::sync::atomic::Ordering::Release);
        self.commit_pending()
    }

    /// Height h requested settled and its log record synced (the log thread's progress).
    fn durable_settled(&self) -> u64 {
        self.settled.min(self.wal.as_ref().map_or(self.height, |w| w.durable()))
    }

    fn commit_pending(&mut self) -> Result<()> {
        let Some(f) = self.pending else { return Ok(()) };
        // the manifest names a base only once the log through it is synced (a crash then
        // replays from the base and the synced log after it)
        if f > self.durable_settled() {
            return Ok(());
        }
        self.join_commit()?;
        self.pending = None;
        let mut old = Vec::new();
        for e in std::fs::read_dir(&self.cfg.dir)? {
            let n = e?.file_name().to_string_lossy().to_string();
            let old_file = (n.starts_with("base-") || n.starts_with("top-") || n.starts_with("basetime-")) && n != base_name(f) && n != top_name(f) && n != time_name(f);
            // archive mode keeps every log section (and its index); else a section the base
            // passed goes with its side index (.idx)
            let old_log = !self.cfg.archive && n.strip_prefix("log-").and_then(|x| x.strip_suffix(".wal").or_else(|| x.strip_suffix(".idx"))).and_then(|x| x.parse::<u64>().ok()).is_some_and(|first| first <= f);
            if old_file || old_log {
                old.push(self.cfg.dir.join(&n));
            }
        }
        // on a side thread: the manifest fsync (about 0.3 s after a 19 GB fold on ext4),
        // then the files it no longer names (unlinking a 19 GB file takes about a second).
        // A crash before the manifest is durable leaves the old manifest, whose base and
        // logs are still there; a crash after it leaves garbage that the next open removes.
        // Archive mode with archive_dir: then the sealed sections at or below the committed
        // base move there (a move failure is a loud line, the files stay).
        let dir = self.cfg.dir.clone();
        let mv = self.cfg.archive.then(|| self.cfg.archive_dir.clone()).flatten().map(|ad| (ad, self.archive_failed.clone()));
        let trim = self.cfg.archive.then(|| (self.cfg.archive_dir.clone(), self.head_time, self.cfg.keep_s, self.cfg.time_of.clone(), self.archive_failed.clone()));
        let hook = self.cfg.hook.clone();
        self.commit_job = Some(std::thread::spawn(move || {
            write_manifest(&dir, f)?;
            hook.at("committed");
            for p in old {
                let _ = std::fs::remove_file(p);
            }
            if let Some((ad, failed)) = mv {
                move_sections(&failed, &dir, &ad, f);
            }
            if let Some((ad, newest, keep_s, tf, failed)) = trim {
                trim_sections(&failed, &dir, ad.as_deref(), f, newest, keep_s, &tf);
            }
            Ok(())
        }));
        Ok(())
    }

    fn join_commit(&mut self) -> Result<()> {
        match self.commit_job.take() {
            Some(j) => j.join().map_err(|_| Error::Invalid("commit thread panicked".into()))?,
            None => Ok(()),
        }
    }

    /// Start warm-up (faster firewood `fwpar warm`, plan "recent keys first"): reads into the
    /// page cache, in one ascending pass, the base pages that the keys of the write log since
    /// the base (the overlay) touch: pass 1 the lookup pages of every written account (and
    /// its code) and slot; pass 2, with the budget left, the whole slot range of every written
    /// contract, smallest first. At most `budget` bytes. Call before the first block.
    pub fn warm(&self, budget: u64) -> Result<Warm> {
        if self.is_firewood() || self.backend.flat().share().is_some() {
            // a resumed fold: the old base is partly punched; the new base fills as it runs
            return Ok(Warm::default());
        }
        let t = std::time::Instant::now();
        let b = &*self.backend.flat().cur;
        let mut w = Warm::default();
        let mut keys = Vec::new();
        let mut whole = Vec::new();
        let layers = [self.frozen.as_deref(), Some(&self.live)];
        let mut seen: BTreeSet<H256> = BTreeSet::new();
        for o in layers.into_iter().flatten() {
            for (k, x) in &o.accts {
                let first = seen.insert(*k);
                if first {
                    w.accts += 1;
                    keys.push(b.acct_lookup_bytes(k));
                    let ch = match x.state {
                        AcctState::Set(a) => Some(a.code_hash),
                        _ => b.account(k)?.map(|r| r.acct.code_hash),
                    };
                    if let Some(r) = ch.filter(|h| *h != EMPTY_CODE).and_then(|h| b.code_bytes(&h)) {
                        keys.push(r);
                    }
                }
                for sk in x.slots.keys() {
                    w.slots += 1;
                    keys.extend(b.slot_lookup_bytes(k, sk));
                }
                if first && !x.slots.is_empty() {
                    w.contracts += 1;
                    whole.push(b.acct_slots_bytes(k));
                }
            }
        }
        w.keys = b.warm(keys, budget)?;
        whole.sort_by_key(|r| r.1 - r.0);
        w.whole = b.warm(whole, budget.saturating_sub(w.keys.0))?;
        w.ms = t.elapsed().as_secs_f64() * 1e3;
        Ok(w)
    }

    /// Bytes of the base file in the page cache (one mincore over the mapping).
    pub fn base_resident_bytes(&self) -> u64 {
        self.flat_base().map_or(0, |b| b.resident(0, usize::MAX).iter().map(|&x| x as u64).sum::<u64>() * 4096)
    }

    pub fn fold_running(&self) -> bool {
        self.fold.is_some()
    }

    /// A fold runs or its base waits for the commit: the db dir is not a consistent copy
    /// source (`fold_in_progress`).
    pub fn fold_uncommitted(&self) -> bool {
        self.fold.is_some() || self.pending.is_some()
    }

    /// Syncs the log and waits for a running fold.
    pub fn close(mut self) -> Result<()> {
        if self.fold.is_some() {
            self.poll_fold(true)?;
        }
        // the log synced, then a base that waited only for that becomes the manifest's
        if let Some(w) = self.wal.as_mut() {
            w.sync_wait(self.height)?;
        }
        self.commit_pending()?;
        self.join_commit()?;
        if let Some(w) = self.wal.as_mut() {
            w.close()?;
        }
        // an index that failed (printed when it failed) is built again at the next start:
        // not an error of the close
        let _ = self.wait_index();
        if let Backend::Firewood(fw) = self.backend {
            fw.close()?;
        }
        Ok(())
    }

    /// Times an account trie build at depth d (what an account re-cut does), checks its root.
    pub fn time_acct_build(&self, d: u8) -> Result<(f64, u64)> {
        if self.is_firewood() { return Err(Error::Invalid("flat trie operation on Firewood".into())); }
        let t = std::time::Instant::now();
        let tr = CutTrie::build(&self.view(), d, &mut Hasher::default())?;
        let secs = t.elapsed().as_secs_f64();
        if tr.root() != self.acct.root() {
            return Err(Error::RootMismatch { what: "account build".into(), want: self.acct.root(), got: tr.root() });
        }
        Ok((secs, tr.count()))
    }

    pub fn acct_depth(&self) -> u8 {
        self.acct.depth
    }

    /// Full rehash of the current state from scratch (slow; for tests and audits).
    pub fn full_rehash(&self) -> Result<H256> {
        if self.is_firewood() { return Err(Error::Invalid("flat trie operation on Firewood".into())); }
        let v = self.view();
        let accts = v.accts_range(&[0; 32], None)?;
        let mut keys = Vec::new();
        let mut vals = Vec::new();
        let mut ends = Vec::new();
        for (k, a, _) in &accts {
            let kv = v.slots_range(k, &[0; 32], None)?;
            let sk: Vec<H256> = kv.iter().map(|x| x.0).collect();
            let mut sv = Vec::new();
            let mut se = Vec::new();
            for (_, x) in &kv {
                storage_leaf(&mut sv, x);
                se.push(sv.len());
            }
            let mut vs = Vec::new();
            let mut s = 0;
            for e in se {
                vs.push(&sv[s..e]);
                s = e;
            }
            let sroot = crate::node::root_of(&sk, &vs);
            keys.push(*k);
            account_leaf(&mut vals, a, &sroot, self.cfg.five_fields);
            ends.push(vals.len());
        }
        let mut vs = Vec::new();
        let mut s = 0;
        for e in ends {
            vs.push(&vals[s..e]);
            s = e;
        }
        Ok(crate::node::root_of(&keys, &vs))
    }

    /// A digest of the live overlay (accounts with state, wipe flag, slots and storage root;
    /// codes), the trie shapes (account trie depth; each cut trie's owner, depth and root)
    /// and the re-cut flags waiting for the epoch end: two stores with the same digest hold
    /// the same overlay and cut the same way (tests compare the two restart replays).
    pub fn overlay_digest(&self) -> H256 {
        let mut b: Vec<u8> = Vec::new();
        for (k, a) in &self.live.accts {
            b.extend_from_slice(k);
            b.extend_from_slice(format!("{:?}|{}|{:?}", a.state, a.wiped, a.sroot).as_bytes());
            for (sk, sv) in &a.slots {
                b.extend_from_slice(sk);
                b.extend_from_slice(sv);
            }
        }
        let mut codes: Vec<_> = self.live.codes.iter().collect();
        codes.sort_by_key(|x| *x.0);
        for (h, c) in codes {
            b.extend_from_slice(h);
            b.extend_from_slice(c);
        }
        b.push(self.acct.depth);
        let mut tries: Vec<_> = self.tries.iter().collect();
        tries.sort_by_key(|x| *x.0);
        for (k, t) in tries {
            b.extend_from_slice(k);
            b.push(t.depth);
            b.extend_from_slice(&t.root());
        }
        for k in self.grow.iter().chain(&self.over) {
            b.extend_from_slice(k);
        }
        b.push(self.acct_over as u8);
        keccak256(&b)
    }

    /// Flat stores only. Use `flat_base` for either backend.
    pub fn base(&self) -> &Base {
        &self.backend.flat().cur
    }

    /// Flat stores only. The base, shared (for a side thread's working set scan without the store lock; the
    /// holder of the last reference calls `Base::release_pages` before dropping it).
    pub fn base_arc(&self) -> Arc<Base> {
        self.backend.flat().cur.clone()
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }}
