//! Speculative block prefetch (`--prefetch shadow|on`, default off).
//!
//! The block thread hands each live block to one worker thread (pinned to vCPUs 2-3) just
//! before its real execution (`Prefetcher::submit`, a try_send on a queue of 2: a full queue
//! drops the block) and tells it when the execution ended (`Ticket::done`, two atomic
//! stores). The worker runs the block's txs on a throwaway view (`sae::run::speculate`,
//! lenient, results thrown away): every state read takes the store lock with `try_read`
//! for that one read only (a writer waiting makes it fail: the read answers a guess) and
//! reads through the store's probing reads (`store::base::Probe`), which touch a base page
//! only when mincore says it is in the page cache. A read that needs a page that is not
//! there answers zero (an account: absent, a code: none) and names the page. Passes repeat
//! (at most 3) while the pages named by the last pass become resident.
//!
//! - shadow: nothing is read: the worker only watches (mincore every 50 us) when each named
//!   page becomes resident, which is the real execution (or another thread) faulting it in.
//! - on: each named page is read at once with fadvise WILLNEED (async, that page only), the
//!   earliest named first: at most 64 per pass and 256 per block (the rest count as capped).
//!
//! One `PREFETCH` line per block that named pages or whose execution had major faults, one
//! `PREFETCH_AGG` line every 60 s.

use crate::base::info_of;
use alloy_primitives::{Address, Bytes, B256, U256};
use anyhow::{bail, Result};
use buddy::Blk;
use revm::state::{AccountInfo, Bytecode};
use sae::net::Net;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use store::base::{Base, Probe};
use store::{Spec, Store};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Off,
    Shadow,
    On,
}

impl Mode {
    pub fn parse(s: &str) -> Result<Mode> {
        Ok(match s {
            "off" => Mode::Off,
            "shadow" => Mode::Shadow,
            "on" => Mode::On,
            _ => bail!("--prefetch {s}: off, shadow or on"),
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Shadow => "shadow",
            Mode::On => "on",
        }
    }
}

/// Runtime choices for mode on (`--prefetch-*` flags, for live A/B); the default is
/// the plain behaviour: WILLNEED from the worker, 64 reads per pass, 3 passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tune {
    /// reader threads, each a blocking pread of one page at a time (so at most this many
    /// reads in flight), at `ioprio`; 0: fadvise WILLNEED from the worker
    pub readers: u32,
    pub ioprio: Ioprio,
    /// gate-first: pages read per pass at most (0: WN_PASS); a page named but not read in
    /// one pass can be read in a later one
    pub gate: u32,
    /// the per-pass limit doubles each pass (up to WN_PASS)
    pub grow: bool,
    /// a pass is cut once it named more than this many pages the previous pass did not
    /// name (0: never)
    pub diverge: u32,
    /// passes per block at most
    pub passes: u32,
}

impl Default for Tune {
    fn default() -> Tune {
        Tune { readers: 0, ioprio: Ioprio::Idle, gate: 0, grow: false, diverge: 0, passes: 3 }
    }
}

impl Tune {
    /// Pages a pass may read (pass counts from 1).
    fn per_pass(&self, pass: u32) -> u32 {
        let g = if self.gate == 0 { WN_PASS } else { self.gate.min(WN_PASS) };
        if self.grow {
            g.saturating_mul(1 << pass.saturating_sub(1).min(16)).min(WN_PASS)
        } else {
            g
        }
    }

    /// A page named again in a later pass may be read then (else: only when first named).
    fn reread(&self) -> bool {
        self.gate != 0 || self.grow
    }

    pub fn name(&self) -> String {
        let rd = if self.readers == 0 { "fadvise".to_string() } else { format!("pread{}/{}", self.readers, self.ioprio.name()) };
        format!("{rd},gate{}{},div{},p{}", self.gate, if self.grow { "grow" } else { "" }, self.diverge, self.passes)
    }
}

/// The reader threads' IO priority (ioprio_set). The class and level take effect under the
/// bfq scheduler; mq-deadline (kernel 5.14+) honours the class only (idle below be); none
/// ignores both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ioprio {
    None,
    Idle,
    Be7,
}

impl Ioprio {
    pub fn parse(s: &str) -> Result<Ioprio> {
        Ok(match s {
            "none" => Ioprio::None,
            "idle" => Ioprio::Idle,
            "be7" => Ioprio::Be7,
            _ => bail!("--prefetch-ioprio {s}: none, idle or be7"),
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Ioprio::None => "none",
            Ioprio::Idle => "idle",
            Ioprio::Be7 => "be7",
        }
    }
    /// Sets this thread's IO priority; true when set (or none asked).
    fn set(self) -> bool {
        let v = match self {
            Ioprio::None => return true,
            Ioprio::Idle => 3 << 13,
            Ioprio::Be7 => (2 << 13) | 7,
        };
        // IOPRIO_WHO_PROCESS with id 0: the calling thread
        unsafe { libc::syscall(libc::SYS_ioprio_set, 1, 0, v) == 0 }
    }
}

/// The block devices' schedulers (`/sys/block/*/queue/scheduler`), for the start line.
fn schedulers() -> String {
    let mut v: Vec<String> = std::fs::read_dir("/sys/block")
        .map(|d| d.flatten().filter_map(|e| Some(format!("{}:{}", e.file_name().to_str()?, std::fs::read_to_string(e.path().join("queue/scheduler")).ok()?.trim().replace(' ', "/")))).collect())
        .unwrap_or_default();
    v.sort();
    v.join(",")
}
/// A pass whose named pages are not all resident after this runs the next one anyway (if at
/// least one became resident; else the passes end).
const PASS_WAIT: Duration = Duration::from_millis(2);
/// Residency poll step.
const POLL: Duration = Duration::from_micros(50);
/// A job ends this long after its hand-off even if the execution never reported its end.
const JOB_MAX: Duration = Duration::from_secs(1);
const QUEUE: usize = 2;
/// On: page reads (WILLNEED) per pass and per block at most; the earliest named go first
/// (a wrong early value can make a pass name thousands of wrong pages).
const WN_PASS: u32 = 64;
const WN_BLOCK: u32 = 256;
/// Page reads queued for the reader threads at most (a full queue drops the read).
const READQ: usize = 256;
/// The worker's vCPUs.
const CPUS: [usize; 2] = [2, 3];

/// The real execution's times, written by the block thread, read by the worker.
struct Clock {
    /// the hand-off, just before the real execution starts
    t0: Instant,
    /// ns after t0 when the real execution ended; 0 while it runs
    end_ns: AtomicU64,
    /// the real execution's major faults (u64::MAX: unknown, it failed)
    majflt: AtomicU64,
    /// reader threads (`Tune::readers`): reads in flight now and at the execution's end,
    /// reads done before and after the end, queued reads skipped (the end had come)
    rd: [AtomicU32; 5],
}

const RD_INFLIGHT: usize = 0;
const RD_AT_END: usize = 1;
const RD_DONE: usize = 2;
const RD_LATE: usize = 3;
const RD_SKIPPED: usize = 4;

impl Clock {
    fn new() -> Clock {
        Clock { t0: Instant::now(), end_ns: AtomicU64::new(0), majflt: AtomicU64::new(u64::MAX), rd: Default::default() }
    }

    fn set_end(&self) {
        self.rd[RD_AT_END].store(self.rd[RD_INFLIGHT].load(Ordering::Relaxed), Ordering::Relaxed);
        self.end_ns.store((self.t0.elapsed().as_nanos() as u64).max(1), Ordering::Release);
    }

    fn end(&self) -> Option<u64> {
        match self.end_ns.load(Ordering::Acquire) {
            0 => None,
            e => Some(e),
        }
    }
}

/// The block thread's end of one handed-off block.
pub struct Ticket(Arc<Clock>);

impl Ticket {
    /// The real execution ended with `majflt` major faults (a few atomic loads and stores).
    pub fn done(self, majflt: u64) {
        self.0.majflt.store(majflt, Ordering::Relaxed);
        self.0.set_end();
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if self.0.end_ns.load(Ordering::Relaxed) == 0 {
            self.0.set_end();
        }
    }
}

struct Job {
    b: Arc<Blk>,
    base_fee: u64,
    p_time: u64,
    spec: Option<Arc<Spec>>,
    /// the hand-off, ms after the block's recvNs
    after_recv_ms: f64,
    clock: Arc<Clock>,
}

#[derive(Default)]
struct Counts {
    submitted: AtomicU64,
    dropped: AtomicU64,
}

pub struct Prefetcher {
    tx: SyncSender<Job>,
    counts: Arc<Counts>,
    stop: Arc<AtomicBool>,
}

impl Prefetcher {
    /// The queue and its receiving end (the worker's).
    fn queue() -> (Prefetcher, Receiver<Job>) {
        let (tx, rx) = sync_channel(QUEUE);
        (Prefetcher { tx, counts: Arc::default(), stop: Arc::default() }, rx)
    }

    /// Starts the worker on a scoped thread; it ends at `stop` or when this is dropped. A
    /// panic in it ends only the worker (later blocks are dropped at `submit`).
    pub fn start<'s, 'e>(s: &'s std::thread::Scope<'s, 'e>, st: &'e RwLock<Store>, net: Net, mode: Mode, tune: Tune) -> Prefetcher {
        let (p, rx) = Prefetcher::queue();
        let (counts, stop) = (p.counts.clone(), p.stop.clone());
        let rd = (mode == Mode::On && tune.readers > 0).then(|| start_readers(s, tune));
        std::thread::Builder::new().name("prefetch".into()).spawn_scoped(s, move || {
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| worker(st, net, mode, tune, rd, rx, &counts, &stop))).is_err() {
                    println!("PREFETCH worker panicked: stopped");
                }
            }).expect("prefetch thread");
        p
    }

    /// Hands block b to the worker just before its real execution on `spec` (None: the
    /// persisted state). Never blocks: a full queue drops the block (None).
    pub fn submit(&self, b: Arc<Blk>, base_fee: u64, p_time: u64, spec: Option<Arc<Spec>>) -> Option<Ticket> {
        self.counts.submitted.fetch_add(1, Ordering::Relaxed);
        let after_recv_ms = (buddy::clock::wall_ns() as f64 - b.recv_ns as f64) / 1e6;
        let clock = Arc::new(Clock::new());
        match self.tx.try_send(Job { b, base_fee, p_time, spec, after_recv_ms, clock: clock.clone() }) {
            Ok(()) => Some(Ticket(clock)),
            Err(_) => {
                self.counts.dropped.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// One page for the reader threads.
struct Req {
    off: u64,
    base: Arc<Base>,
    clock: Arc<Clock>,
}

/// The reader threads (`Tune::readers`, pinned beside the worker, at `Tune::ioprio`); they
/// end when the worker drops the queue's sending end.
fn start_readers<'s>(s: &'s std::thread::Scope<'s, '_>, tune: Tune) -> SyncSender<Req> {
    let (tx, rx) = sync_channel::<Req>(READQ);
    let rx = Arc::new(Mutex::new(rx));
    for i in 0..tune.readers {
        let rx = rx.clone();
        std::thread::Builder::new().name(format!("prefetch-rd{i}")).spawn_scoped(s, move || reader(&rx, tune.ioprio)).expect("prefetch reader thread");
    }
    tx
}

fn reader(rx: &Mutex<Receiver<Req>>, prio: Ioprio) {
    pin(&CPUS);
    if !prio.set() {
        println!("PREFETCH reader: ioprio_set {} failed: {}", prio.name(), std::io::Error::last_os_error());
    }
    loop {
        let r = rx.lock().unwrap().recv();
        let Ok(r) = r else { return };
        let c = &r.clock;
        if c.end().is_some() {
            c.rd[RD_SKIPPED].fetch_add(1, Ordering::Relaxed);
            continue;
        }
        c.rd[RD_INFLIGHT].fetch_add(1, Ordering::Relaxed);
        r.base.read_page(r.off);
        c.rd[RD_INFLIGHT].fetch_sub(1, Ordering::Relaxed);
        c.rd[if c.end().is_some() { RD_LATE } else { RD_DONE }].fetch_add(1, Ordering::Relaxed);
    }
}

fn pin(cpus: &[usize]) -> bool {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        for &c in cpus {
            libc::CPU_SET(c, &mut set);
        }
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
    }
}

fn thread_cpu_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn ms(ns: u64) -> f64 {
    ns as f64 / 1e6
}

/// A page a speculative read needed and did not find in the page cache.
#[derive(Clone, Copy)]
struct Named {
    /// ns after the hand-off when it was named
    t_ns: u64,
    region: u8,
    /// ns after the hand-off when it was first seen resident (0: not yet)
    res_ns: u64,
}

/// The unwind payload that cuts a pass short: the real execution ended, so nothing the pass
/// could still name would come in time (`resume_unwind`: no panic message).
struct Ended;

/// The unwind payload of a pass cut by `Tune::diverge`.
struct Diverged;

/// The throwaway state of one speculative pass: the store's probing reads, one try_read per
/// read; misses answer zero. A read after the real execution's end cuts the pass (`Ended`).
struct View<'a> {
    st: &'a RwLock<Store>,
    clock: Option<&'a Arc<Clock>>,
    spec: Option<&'a Spec>,
    base: &'a Arc<Base>,
    mode: Mode,
    t0: Instant,
    named: &'a RefCell<HashMap<u64, Named>>,
    codes: &'a RefCell<HashMap<B256, Bytecode>>,
    unknown: Cell<u64>,
    busy: Cell<u64>,
    /// on: pages read this pass, this block; named pages not read for the caps
    pass_reads: Cell<u32>,
    read_in: Cell<u64>,
    capped: Cell<u64>,
    tune: Tune,
    /// the reader threads' queue (None: fadvise)
    rd: Option<&'a SyncSender<Req>>,
    /// reads the reader queue was full for
    rd_full: Cell<u64>,
    /// pass number (from 1); pages read (on), named this pass, named the pass before, read
    /// this pass; pages this pass named that the last did not
    pass: Cell<u32>,
    issued: RefCell<HashSet<u64>>,
    cur: RefCell<HashSet<u64>>,
    prev: RefCell<HashSet<u64>>,
    pass_issued: RefCell<Vec<u64>>,
    pass_new: Cell<u32>,
}

impl<'a> View<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(st: &'a RwLock<Store>, clock: Option<&'a Arc<Clock>>, spec: Option<&'a Spec>, base: &'a Arc<Base>, mode: Mode, t0: Instant, named: &'a RefCell<HashMap<u64, Named>>, codes: &'a RefCell<HashMap<B256, Bytecode>>) -> View<'a> {
        View {
            st,
            clock,
            spec,
            base,
            mode,
            t0,
            named,
            codes,
            unknown: Cell::new(0),
            busy: Cell::new(0),
            pass_reads: Cell::new(0),
            read_in: Cell::new(0),
            capped: Cell::new(0),
            tune: Tune::default(),
            rd: None,
            rd_full: Cell::new(0),
            pass: Cell::new(0),
            issued: RefCell::default(),
            cur: RefCell::default(),
            prev: RefCell::default(),
            pass_issued: RefCell::default(),
            pass_new: Cell::new(0),
        }
    }

    fn with(mut self, tune: Tune, rd: Option<&'a SyncSender<Req>>) -> View<'a> {
        self.tune = tune;
        self.rd = rd;
        self
    }

    fn new_pass(&self) {
        self.pass.set(self.pass.get() + 1);
        self.pass_reads.set(0);
        self.pass_new.set(0);
        *self.prev.borrow_mut() = self.cur.take();
        self.pass_issued.borrow_mut().clear();
    }

    /// Names one page; on: reads it in, within the caps (the plain tune: only when first
    /// named). `Tune::diverge` cuts the pass (unwinds with `Diverged`).
    fn name(&self, off: u64, region: u8) {
        let now = self.t0.elapsed().as_nanos() as u64;
        let first = match self.named.borrow_mut().entry(off) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(Named { t_ns: now, region, res_ns: 0 });
                true
            }
            _ => false,
        };
        if self.cur.borrow_mut().insert(off) && !self.prev.borrow().contains(&off) {
            self.pass_new.set(self.pass_new.get() + 1);
            if self.tune.diverge > 0 && self.pass_new.get() > self.tune.diverge {
                std::panic::resume_unwind(Box::new(Diverged));
            }
        }
        if self.mode != Mode::On || !(first || self.tune.reread()) || self.issued.borrow().contains(&off) {
            return;
        }
        if self.pass_reads.get() < self.tune.per_pass(self.pass.get().max(1)) && self.read_in.get() < WN_BLOCK as u64 {
            self.pass_reads.set(self.pass_reads.get() + 1);
            self.read_in.set(self.read_in.get() + 1);
            self.issued.borrow_mut().insert(off);
            self.pass_issued.borrow_mut().push(off);
            match (self.rd, self.clock) {
                (Some(tx), Some(c)) => {
                    if tx.try_send(Req { off, base: self.base.clone(), clock: c.clone() }).is_err() {
                        self.rd_full.set(self.rd_full.get() + 1);
                    }
                }
                _ => self.base.willneed(off),
            }
        } else {
            self.capped.set(self.capped.get() + 1);
        }
    }
}

impl View<'_> {
    fn read<T>(&self, f: impl FnOnce(&store::At, &mut Probe) -> Option<T>) -> Option<T> {
        if self.clock.is_some_and(|c| c.end().is_some()) {
            std::panic::resume_unwind(Box::new(Ended));
        }
        let mut p = Probe { base_height: self.base.h.height, ..Default::default() };
        let r = match self.st.try_read() {
            Ok(g) => f(&g.at(self.spec), &mut p),
            Err(_) => {
                self.busy.set(self.busy.get() + 1);
                return None;
            }
        };
        self.unknown.set(self.unknown.get() + p.unknown);
        for (off, region) in p.miss {
            self.name(off, region);
        }
        r
    }
}

impl sae::state::Base for &View<'_> {
    fn account(&self, a: Address) -> Option<(AccountInfo, bool)> {
        self.read(|at, p| at.account_probe(&a.0 .0, p)).flatten().map(|x| (info_of(&x), x.multicoin))
    }
    fn storage(&self, a: Address, slot: U256) -> U256 {
        self.read(|at, p| at.storage_probe(&a.0 .0, &slot.to_be_bytes::<32>(), p)).map_or(U256::ZERO, U256::from_be_bytes)
    }
    fn code(&self, h: B256) -> Option<Bytecode> {
        if let Some(c) = self.codes.borrow().get(&h) {
            return Some(c.clone());
        }
        let c = self.read(|at, p| at.code_probe(&h.0, p)).flatten()?;
        let b = Bytecode::new_raw(Bytes::copy_from_slice(&c));
        self.codes.borrow_mut().insert(h, b.clone());
        Some(b)
    }
    fn block_hash(&self, _: u64) -> B256 {
        B256::ZERO
    }
}

/// What one job saw.
#[derive(Default)]
struct Out {
    /// the job ran passes (else: stale, or the lock was busy at its start)
    ran: bool,
    stale: bool,
    busy_start: bool,
    passes: u32,
    named: u64,
    regions: [u64; 4],
    covered: u64,
    covered_03: u64,
    leads_ms: Vec<f64>,
    named_ms: Vec<f64>,
    unused: u64,
    majflt: Option<u64>,
    exec_ms: f64,
    pick_ms: f64,
    spec_cpu_ns: u64,
    spec_wall_ms: f64,
    poll_cpu_ns: u64,
    unknown: u64,
    busy: u64,
    /// passes cut at the real execution's end
    cut: u64,
    /// pages each pass named first
    pass_named: Vec<usize>,
    /// on: pages read in, pages named but not read (caps)
    read_in: u64,
    capped: u64,
    /// passes cut by `Tune::diverge`
    diverged: u64,
    /// reader threads: reads in flight at the execution's end, done before it, done after
    /// it, skipped (queued past the end), dropped (queue full); at the job's end
    rd: [u64; 5],
    panics: u64,
}

/// Marks the named pages that are resident now as seen at `at_ns`.
fn poll(base: &Base, named: &RefCell<HashMap<u64, Named>>, at_ns: u64) {
    for (off, n) in named.borrow_mut().iter_mut() {
        if n.res_ns == 0 && base.page_resident(*off) {
            n.res_ns = at_ns.max(1);
        }
    }
}

fn run_job(st: &RwLock<Store>, net: Net, mode: Mode, tune: Tune, rd: Option<&SyncSender<Req>>, j: &Job, stop: &AtomicBool) -> Out {
    let mut o = Out { pick_ms: ms(j.clock.t0.elapsed().as_nanos() as u64), ..Default::default() };
    if j.clock.end().is_some() {
        o.stale = true;
        return o;
    }
    let base = match st.try_read() {
        Ok(g) => match g.flat_base() {
            Some(base) => base.clone(),
            None => return o,
        },
        Err(_) => {
            o.busy_start = true;
            return o;
        }
    };
    o.ran = true;
    let named: RefCell<HashMap<u64, Named>> = RefCell::default();
    let codes: RefCell<HashMap<B256, Bytecode>> = RefCell::default();
    let v = View::new(st, Some(&j.clock), j.spec.as_deref(), &base, mode, j.clock.t0, &named, &codes).with(tune, rd);
    let t_pick = Instant::now();
    // the pages the last pass named, and when it ended
    let mut last: Vec<u64> = Vec::new();
    let mut last_end = Instant::now();
    let mut more = true;
    let mut ready = true;
    let now_ns = || j.clock.t0.elapsed().as_nanos() as u64;
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let end = j.clock.end();
        if more && ready && end.is_none() && o.passes < tune.passes {
            o.passes += 1;
            v.new_pass();
            let before: std::collections::HashSet<u64> = named.borrow().keys().copied().collect();
            let c0 = thread_cpu_ns();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sae::run::speculate(net, &j.b.block, j.base_fee, j.p_time, &v)));
            o.spec_cpu_ns += thread_cpu_ns() - c0;
            match r {
                Err(p) if p.is::<Ended>() => o.cut += 1,
                Err(p) if p.is::<Diverged>() => o.diverged += 1,
                Err(_) => o.panics += 1,
                Ok(_) => {}
            }
            o.spec_wall_ms = t_pick.elapsed().as_secs_f64() * 1e3;
            last = named.borrow().keys().filter(|k| !before.contains(k)).copied().collect();
            o.pass_named.push(last.len());
            // gate-first: the next pass waits for the pages this one read
            if mode == Mode::On && tune.reread() {
                last = v.pass_issued.borrow().clone();
            }
            last_end = Instant::now();
            more = !last.is_empty();
        }
        let c0 = thread_cpu_ns();
        match end {
            // the last look: a page resident now became so before the end (or within one
            // poll step after it)
            Some(e) => poll(&base, &named, e),
            None => poll(&base, &named, now_ns()),
        }
        o.poll_cpu_ns += thread_cpu_ns() - c0;
        if end.is_some() || j.clock.t0.elapsed() > JOB_MAX {
            break;
        }
        ready = false;
        if more {
            let m = named.borrow();
            let res = last.iter().filter(|k| m[*k].res_ns != 0).count();
            let waited = last_end.elapsed() >= PASS_WAIT;
            ready = res == last.len() || (waited && res > 0);
            if waited && res == 0 {
                more = false;
            }
        }
        if !ready {
            std::thread::sleep(POLL);
        }
    }
    let end = j.clock.end();
    let majflt = j.clock.majflt.load(Ordering::Relaxed);
    o.majflt = (end.is_some() && majflt != u64::MAX).then_some(majflt);
    o.exec_ms = end.map_or(f64::NAN, ms);
    let end_ns = end.unwrap_or(u64::MAX);
    for n in named.borrow().values() {
        o.named += 1;
        o.regions[(n.region as usize).min(3)] += 1;
        o.named_ms.push(ms(n.t_ns));
        if n.res_ns != 0 && n.res_ns <= end_ns {
            o.covered += 1;
            let lead = ms(n.res_ns.saturating_sub(n.t_ns));
            o.covered_03 += (lead >= 0.3) as u64;
            o.leads_ms.push(lead);
        } else {
            o.unused += 1;
        }
    }
    o.unknown = v.unknown.get();
    o.busy = v.busy.get();
    o.read_in = v.read_in.get();
    o.capped = v.capped.get();
    let r = &j.clock.rd;
    o.rd = [r[RD_AT_END].load(Ordering::Relaxed) as u64, r[RD_DONE].load(Ordering::Relaxed) as u64, r[RD_LATE].load(Ordering::Relaxed) as u64, r[RD_SKIPPED].load(Ordering::Relaxed) as u64, v.rd_full.get()];
    o
}

/// p-quantile of v (sorted in place); NaN when empty.
fn q(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    v[((v.len() - 1) as f64 * p).round() as usize]
}

fn line(h: u64, txs: usize, after_recv_ms: f64, mode: Mode, tune: &Tune, o: &mut Out) -> String {
    let f = o.majflt.map_or("?".to_string(), |x| x.to_string());
    format!(
        "PREFETCH {h} mode {} tune {} txs {txs} passes {} pass_named {} named {} read_in {} capped {} (acct {} slot {} code {} index {}) covered {} lead_ge_0.3ms {} lead_ms p50 {:.3} min {:.3} named_ms p50 {:.3} max {:.3} unused {} exec_majflt {f} exec_ms {:.3} handoff_after_recv_ms {after_recv_ms:.2} pick_ms {:.3} spec_cpu_ms {:.3} spec_wall_ms {:.3} poll_cpu_ms {:.3} unknown {} busy {} cut {} diverged {} rd_inflight_at_end {} rd_done {} rd_late {} rd_skipped {} rd_full {} panics {}",
        mode.name(),
        tune.name(),
        o.passes,
        if o.pass_named.is_empty() { "-".to_string() } else { o.pass_named.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",") },
        o.named,
        o.read_in,
        o.capped,
        o.regions[0],
        o.regions[1],
        o.regions[2],
        o.regions[3],
        o.covered,
        o.covered_03,
        q(&mut o.leads_ms, 0.5),
        q(&mut o.leads_ms, 0.0),
        q(&mut o.named_ms, 0.5),
        q(&mut o.named_ms, 1.0),
        o.unused,
        o.exec_ms,
        o.pick_ms,
        ms(o.spec_cpu_ns),
        o.spec_wall_ms,
        ms(o.poll_cpu_ns),
        o.unknown,
        o.busy,
        o.cut,
        o.diverged,
        o.rd[0],
        o.rd[1],
        o.rd[2],
        o.rd[3],
        o.rd[4],
        o.panics
    )
}

/// The 60 s aggregate.
#[derive(Default)]
struct Agg {
    jobs: u64,
    stale: u64,
    busy_start: u64,
    with_faults: u64,
    majflt: u64,
    named: u64,
    covered: u64,
    covered_03: u64,
    unused: u64,
    spec_cpu_ms: Vec<f64>,
    poll_cpu_ns: u64,
    busy: u64,
    cut: u64,
    read_in: u64,
    capped: u64,
    diverged: u64,
    rd: [u64; 5],
    panics: u64,
}

impl Agg {
    fn add(&mut self, o: &Out) {
        self.stale += o.stale as u64;
        self.busy_start += o.busy_start as u64;
        if !o.ran {
            return;
        }
        self.jobs += 1;
        let f = o.majflt.unwrap_or(0);
        self.with_faults += (f > 0) as u64;
        self.majflt += f;
        self.named += o.named;
        self.covered += o.covered;
        self.covered_03 += o.covered_03;
        self.unused += o.unused;
        self.spec_cpu_ms.push(ms(o.spec_cpu_ns));
        self.poll_cpu_ns += o.poll_cpu_ns;
        self.busy += o.busy;
        self.cut += o.cut;
        self.read_in += o.read_in;
        self.capped += o.capped;
        self.diverged += o.diverged;
        for (a, b) in self.rd.iter_mut().zip(o.rd) {
            *a += b;
        }
        self.panics += o.panics;
    }

    fn line(&mut self, mode: Mode, secs: f64, submitted: u64, dropped: u64) -> String {
        let mean = if self.spec_cpu_ms.is_empty() { f64::NAN } else { self.spec_cpu_ms.iter().sum::<f64>() / self.spec_cpu_ms.len() as f64 };
        format!(
            "PREFETCH_AGG mode {} s {secs:.0} blocks {submitted} dropped {dropped} stale {} busy_start {} jobs {} with_faults {} exec_majflt {} named {} covered {} lead_ge_0.3ms {} unused {} spec_cpu_ms mean {mean:.3} p50 {:.3} p99 {:.3} max {:.3} poll_cpu_ms {:.1} busy {} cut {} read_in {} capped {} diverged {} rd_inflight_at_end {} rd_done {} rd_late {} rd_skipped {} rd_full {} panics {}",
            mode.name(),
            self.stale,
            self.busy_start,
            self.jobs,
            self.with_faults,
            self.majflt,
            self.named,
            self.covered,
            self.covered_03,
            self.unused,
            q(&mut self.spec_cpu_ms, 0.5),
            q(&mut self.spec_cpu_ms, 0.99),
            q(&mut self.spec_cpu_ms, 1.0),
            ms(self.poll_cpu_ns),
            self.busy,
            self.cut,
            self.read_in,
            self.capped,
            self.diverged,
            self.rd[0],
            self.rd[1],
            self.rd[2],
            self.rd[3],
            self.rd[4],
            self.panics
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn worker(st: &RwLock<Store>, net: Net, mode: Mode, tune: Tune, rd: Option<SyncSender<Req>>, rx: Receiver<Job>, counts: &Counts, stop: &AtomicBool) {
    let pinned = pin(&CPUS);
    println!("PREFETCH started mode {} tune {} pinned {CPUS:?} {} schedulers {}", mode.name(), tune.name(), if pinned { "ok" } else { "failed" }, schedulers());
    store::base::quiet_thread();
    let mut agg = Agg::default();
    let mut t = Instant::now();
    let (mut sub0, mut drop0) = (0, 0);
    while !stop.load(Ordering::Relaxed) {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(j) => {
                let mut o = run_job(st, net, mode, tune, rd.as_ref(), &j, stop);
                agg.add(&o);
                if o.ran && (o.named > 0 || o.majflt.unwrap_or(0) > 0) {
                    println!("{}", line(j.b.height, j.b.block.txs.len(), j.after_recv_ms, mode, &tune, &mut o));
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if t.elapsed() >= Duration::from_secs(60) {
            let (s, d) = (counts.submitted.load(Ordering::Relaxed), counts.dropped.load(Ordering::Relaxed));
            println!("{}", agg.line(mode, t.elapsed().as_secs_f64(), s - sub0, d - drop0));
            (sub0, drop0) = (s, d);
            agg = Agg::default();
            t = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blk() -> Arc<Blk> {
        let block = sae::header::CBlock { header: Default::default(), hash: B256::ZERO, txs: vec![], version: 0, ext_data: Default::default() };
        Arc::new(Blk { height: 1, hash: B256::ZERO, parent: B256::ZERO, raw: vec![], block, status: buddy::Status::Seen, backfill: false, recv_ns: 0, send_ns: 0, rx_wall: 0, rx_mono: 0, parse_ns: 0, decode_ns: 0 })
    }

    /// The queue holds 2; the third block is dropped at once (the caller never waits).
    #[test]
    fn full_queue_drops_without_blocking() {
        let (p, rx) = Prefetcher::queue();
        let t = Instant::now();
        let a = p.submit(blk(), 1, 0, None);
        let b = p.submit(blk(), 1, 0, None);
        let c = p.submit(blk(), 1, 0, None);
        assert!(t.elapsed() < Duration::from_millis(50));
        assert!(a.is_some() && b.is_some() && c.is_none());
        assert_eq!(p.counts.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(p.counts.submitted.load(Ordering::Relaxed), 3);
        // done is two stores; a dropped ticket marks the end with unknown faults
        a.unwrap().done(7);
        drop(b);
        let ja = rx.recv().unwrap();
        let jb = rx.recv().unwrap();
        assert!(ja.clock.end().is_some() && ja.clock.majflt.load(Ordering::Relaxed) == 7);
        assert!(jb.clock.end().is_some() && jb.clock.majflt.load(Ordering::Relaxed) == u64::MAX);
        // with the worker gone every block is dropped at once
        drop(rx);
        assert!(p.submit(blk(), 1, 0, None).is_none());
    }

    const DATA: &str = "defi-node-data/fuji";
    const FROM: u64 = 61695896;

    /// The recorded Fuji partial state at FROM - 1 as a store (STORE_TEST_DIR, default the
    /// temp dir), and the raw blocks FROM..FROM+20; None without the recorded data.
    fn fuji(tag: &str) -> Option<(std::path::PathBuf, Store, Vec<sae::header::CBlock>)> {
        let data = std::path::PathBuf::from(DATA);
        if !data.join("state").join(format!("{}.json.gz", FROM + 20)).exists() {
            eprintln!("no recorded Fuji data: skipped");
            return None;
        }
        let root = std::env::var("STORE_TEST_DIR").map(std::path::PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
        let dir = root.join(format!("prefetch-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rec = crate::partial::load(&data.join("state"), FROM, FROM + 20).unwrap();
        let snap = dir.join("p.snap");
        crate::partial::model(&rec.pre).write_snapshot(&snap, true, FROM - 1).unwrap();
        let cfg = store::Config::new(dir.join("db"));
        store::snapshot::import(&snap, &cfg).unwrap();
        let st = Store::open(cfg).unwrap();
        let blocks = (FROM..=FROM + 20)
            .filter_map(|n| {
                let v = sae::oracle::read_gz(data.join("blocks").join(format!("{n}.json.gz")).to_str()?).ok()?;
                let raw: Bytes = v["raw"].as_str()?.parse().ok()?;
                sae::header::decode_block(&raw).ok()
            })
            .filter(|b| !b.txs.is_empty())
            .collect();
        Some((dir, st, blocks))
    }

    /// Drops the base file's pages that this process does not map from the page cache.
    fn drop_base(st: &Store) {
        use std::os::fd::AsRawFd;
        let f = std::fs::File::open(st.base().path()).unwrap();
        f.sync_all().unwrap();
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }

    fn digest(p: &std::path::Path) -> B256 {
        alloy_primitives::keccak256(std::fs::read(p).unwrap())
    }

    /// One job on block b, its execution "ending" after `exec_ms` on another thread.
    fn job(st: &RwLock<Store>, b: &sae::header::CBlock, mode: Mode, exec_ms: u64) -> Out {
        job_t(st, b, mode, Tune::default(), exec_ms)
    }

    fn job_t(st: &RwLock<Store>, b: &sae::header::CBlock, mode: Mode, tune: Tune, exec_ms: u64) -> Out {
        let (p, rx) = Prefetcher::queue();
        let blk = Arc::new(Blk { height: b.header.number, hash: b.hash, parent: b.header.parent_hash, raw: vec![], block: sae::header::CBlock { header: b.header.clone(), hash: b.hash, txs: b.txs.clone(), version: b.version, ext_data: b.ext_data.clone() }, status: buddy::Status::Seen, backfill: false, recv_ns: 0, send_ns: 0, rx_wall: 0, rx_mono: 0, parse_ns: 0, decode_ns: 0 });
        let t = p.submit(blk, 25_000_000_000, b.header.time.saturating_sub(2), None).unwrap();
        let j = rx.recv().unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(exec_ms));
                t.done(3);
            });
            let rd = (tune.readers > 0).then(|| start_readers(s, tune));
            run_job(st, Net::Fuji, mode, tune, rd.as_ref(), &j, &stop)
        })
    }

    /// Shadow: the speculative passes name the cold pages and fault none in (no named page
    /// becomes resident, no write: the store's root and base file stay as they were); on:
    /// the same pages are read (they become resident).
    #[test]
    fn shadow_names_cold_pages_and_reads_nothing_on_reads_them() {
        let Some((dir, st, blocks)) = fuji("job") else { return };
        assert!(!blocks.is_empty());
        let path = st.base().path().to_path_buf();
        let (root, sum) = (st.root(), digest(&path));
        let st = RwLock::new(st);
        let (mut named, mut ran) = (0, 0);
        for b in &blocks {
            drop_base(&st.read().unwrap());
            let o = job(&st, b, Mode::Shadow, 40);
            assert!(o.ran && o.passes >= 1, "block {}: ran {} passes {}", b.header.number, o.ran, o.passes);
            assert_eq!(o.covered, 0, "block {}: shadow made {} named pages resident", b.header.number, o.covered);
            assert_eq!(o.majflt, Some(3));
            named += o.named;
            ran += 1;
        }
        eprintln!("shadow: {ran} blocks, {named} pages named, none became resident");
        assert!(named > 0, "cold frames must be named");
        let mut landed = 0;
        for b in &blocks {
            drop_base(&st.read().unwrap());
            let o = job(&st, b, Mode::On, 40);
            landed += o.covered;
        }
        eprintln!("on: {landed} named pages read in");
        assert!(landed > 0);
        let st = st.into_inner().unwrap();
        assert_eq!((st.root(), digest(&path)), (root, sum), "the speculative reads changed nothing");
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// On with reader threads, gate-first growing passes and the divergence stop: named
    /// pages are read in by the readers, nothing panics, the store is unchanged.
    #[test]
    fn on_with_readers_and_gates_reads_pages_in() {
        let Some((dir, st, blocks)) = fuji("tuned") else { return };
        let path = st.base().path().to_path_buf();
        let (root, sum) = (st.root(), digest(&path));
        let st = RwLock::new(st);
        let tune = Tune { readers: 2, gate: 4, grow: true, diverge: 64, passes: 8, ..Tune::default() };
        let (mut landed, mut done) = (0, 0);
        for b in &blocks {
            drop_base(&st.read().unwrap());
            let o = job_t(&st, b, Mode::On, tune, 40);
            assert_eq!(o.panics, 0);
            landed += o.covered;
            done += o.rd[1] + o.rd[2];
        }
        eprintln!("on {}: {landed} named pages read in, {done} reads done", tune.name());
        assert!(landed > 0 && done > 0);
        let st = st.into_inner().unwrap();
        assert_eq!((st.root(), digest(&path)), (root, sum));
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A speculative read never waits for the store lock: with a writer holding it, it
    /// answers zero at once and counts a busy read.
    #[test]
    fn spec_read_never_waits_for_the_lock() {
        let Some((dir, st, _)) = fuji("lock") else { return };
        let st = RwLock::new(st);
        let base = st.read().unwrap().base_arc();
        let (named, codes) = (RefCell::default(), RefCell::default());
        let v = View::new(&st, None, None, &base, Mode::Shadow, Instant::now(), &named, &codes);
        let w = st.write().unwrap();
        let t = Instant::now();
        let x = sae::state::Base::storage(&&v, Address::ZERO, U256::from(1));
        let y = sae::state::Base::account(&&v, Address::ZERO);
        assert!(t.elapsed() < Duration::from_millis(50));
        assert_eq!((x, y.is_none(), v.busy.get()), (U256::ZERO, true, 2));
        drop(w);
        drop(base);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// After the real execution's end a speculative read cuts its pass (unwinds with
    /// `Ended`) without touching the lock, and run_job counts the cut, not a panic.
    #[test]
    fn a_pass_ends_at_the_real_execution_end() {
        let Some((dir, st, blocks)) = fuji("cut") else { return };
        let st = RwLock::new(st);
        let base = st.read().unwrap().base_arc();
        let clock = Arc::new(Clock::new());
        clock.set_end();
        let (named, codes) = (RefCell::default(), RefCell::default());
        let v = View::new(&st, Some(&clock), None, &base, Mode::Shadow, Instant::now(), &named, &codes);
        let w = st.write().unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sae::state::Base::storage(&&v, Address::ZERO, U256::from(1))));
        assert!(r.unwrap_err().is::<Ended>());
        assert_eq!(v.busy.get(), 0, "no lock was tried");
        drop(w);
        // a whole job whose execution "ends" at once: every pass it starts is cut or done
        let o = job(&st, &blocks[0], Mode::Shadow, 0);
        assert_eq!(o.panics, 0);
        assert!(o.cut <= o.passes as u64);
        drop(base);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// On: at most WN_PASS page reads per pass (the earliest named) and WN_BLOCK per block;
    /// the rest are named and counted as capped, not read.
    #[test]
    fn on_mode_caps_the_page_reads() {
        let Some((dir, st, _)) = fuji("cap") else { return };
        let st = RwLock::new(st);
        let base = st.read().unwrap().base_arc();
        let (named, codes) = (RefCell::default(), RefCell::default());
        let v = View::new(&st, None, None, &base, Mode::On, Instant::now(), &named, &codes);
        let mut off = 0u64;
        let mut name = |v: &View, n: u64| {
            for _ in 0..n {
                v.name(off, 1);
                off += 4096;
            }
        };
        name(&v, 100);
        assert_eq!((v.read_in.get(), v.capped.get()), (WN_PASS as u64, 100 - WN_PASS as u64));
        for _ in 0..5 {
            v.new_pass();
            name(&v, 100);
        }
        assert_eq!(v.read_in.get(), WN_BLOCK as u64);
        assert_eq!(v.read_in.get() + v.capped.get(), 600);
        assert_eq!(named.borrow().len(), 600, "capped pages are still named");
        // shadow reads nothing and caps nothing
        let (named, codes) = (RefCell::default(), RefCell::default());
        let v = View::new(&st, None, None, &base, Mode::Shadow, Instant::now(), &named, &codes);
        name(&v, 100);
        assert_eq!((v.read_in.get(), v.capped.get()), (0, 0));
        drop(base);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The same reads as `View`, but the real ones (faulting pages in): the CPU baseline.
    struct Real<'a>(&'a RwLock<Store>);

    impl sae::state::Base for &Real<'_> {
        fn account(&self, a: Address) -> Option<(AccountInfo, bool)> {
            self.0.read().unwrap().at(None).account(&a.0 .0).unwrap().map(|x| (info_of(&x), x.multicoin))
        }
        fn storage(&self, a: Address, slot: U256) -> U256 {
            U256::from_be_bytes(self.0.read().unwrap().at(None).storage(&a.0 .0, &slot.to_be_bytes::<32>()).unwrap())
        }
        fn code(&self, h: B256) -> Option<Bytecode> {
            self.0.read().unwrap().at(None).code(&h.0).unwrap().map(|c| Bytecode::new_raw(Bytes::copy_from_slice(&c)))
        }
        fn block_hash(&self, _: u64) -> B256 {
            B256::ZERO
        }
    }

    /// CPU of a speculative pass on warm pages: the probing view against the real reads,
    /// and an empty block (the executor's fixed cost). Prints; asserts nothing.
    #[test]
    #[ignore]
    fn bench_spec_cpu() {
        let Some((dir, st, blocks)) = fuji("bench") else { return };
        let st = RwLock::new(st);
        let base = st.read().unwrap().base_arc();
        const REPS: u32 = 20;
        let (mut probe, mut real, mut empty) = (0u64, 0u64, 0u64);
        for b in &blocks {
            let fee = 25_000_000_000;
            let pt = b.header.time.saturating_sub(2);
            let r = Real(&st);
            sae::run::speculate(Net::Fuji, b, fee, pt, &r).unwrap();
            let mut e = sae::header::CBlock { header: b.header.clone(), hash: b.hash, txs: vec![], version: b.version, ext_data: Default::default() };
            e.header.number = b.header.number;
            for _ in 0..REPS {
                let (named, codes) = (RefCell::default(), RefCell::default());
                let v = View::new(&st, None, None, &base, Mode::Shadow, Instant::now(), &named, &codes);
                let c = thread_cpu_ns();
                sae::run::speculate(Net::Fuji, b, fee, pt, &v).unwrap();
                probe += thread_cpu_ns() - c;
                assert!(named.borrow().is_empty());
                let c = thread_cpu_ns();
                sae::run::speculate(Net::Fuji, b, fee, pt, &r).unwrap();
                real += thread_cpu_ns() - c;
                let c = thread_cpu_ns();
                sae::run::speculate(Net::Fuji, &e, fee, pt, &r).unwrap();
                empty += thread_cpu_ns() - c;
            }
        }
        let n = (blocks.len() as u32 * REPS) as f64;
        eprintln!("{} blocks: per block probe view {:.3} ms, real reads {:.3} ms, empty block {:.3} ms", blocks.len(), probe as f64 / n / 1e6, real as f64 / n / 1e6, empty as f64 / n / 1e6);
        drop(base);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tune_default_is_the_plain_one() {
        let t = Tune::default();
        assert_eq!((t.readers, t.gate, t.grow, t.diverge, t.passes, t.reread()), (0, 0, false, 0, 3, false));
        assert_eq!((t.per_pass(1), t.per_pass(3)), (WN_PASS, WN_PASS));
        let g = Tune { gate: 4, grow: true, ..t };
        assert_eq!([1, 2, 3, 4, 5, 6].map(|p| g.per_pass(p)), [4, 8, 16, 32, 64, 64]);
        assert_eq!(Tune { gate: 8, ..t }.per_pass(5), 8);
        assert_eq!(Ioprio::parse("idle").unwrap(), Ioprio::Idle);
        assert_eq!(Ioprio::parse("be7").unwrap(), Ioprio::Be7);
        assert_eq!(Ioprio::parse("none").unwrap(), Ioprio::None);
        assert!(Ioprio::parse("rt").is_err());
        assert_eq!(t.name(), "fadvise,gate0,div0,p3");
    }

    /// Gate-first: a pass reads only its first G new pages; a later pass that names the
    /// unread ones reads them (grow: the limit doubles). The plain tune never rereads.
    #[test]
    fn gate_reads_the_first_pages_then_the_rest() {
        let Some((dir, st, _)) = fuji("gate") else { return };
        let st = RwLock::new(st);
        let base = st.read().unwrap().base_arc();
        let names = |v: &View, from: u64, n: u64| {
            for i in from..from + n {
                v.name(i * 4096, 1);
            }
        };
        for (tune, want) in [(Tune { gate: 4, ..Tune::default() }, [4, 8, 10]), (Tune { gate: 2, grow: true, ..Tune::default() }, [2, 6, 10]), (Tune::default(), [10, 10, 10])] {
            let (named, codes) = (RefCell::default(), RefCell::default());
            let v = View::new(&st, None, None, &base, Mode::On, Instant::now(), &named, &codes).with(tune, None);
            let mut got = [0; 3];
            for g in &mut got {
                v.new_pass();
                names(&v, 0, 10);
                *g = v.read_in.get();
            }
            assert_eq!(got, want, "{}", tune.name());
        }
        drop(base);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Divergence stop: a pass is cut (`Diverged`) once it names more than D pages the last
    /// pass did not name; pages the last pass named do not count.
    #[test]
    fn diverge_cuts_a_pass_naming_new_pages() {
        let Some((dir, st, _)) = fuji("div") else { return };
        let st = RwLock::new(st);
        let base = st.read().unwrap().base_arc();
        let (named, codes) = (RefCell::default(), RefCell::default());
        let v = View::new(&st, None, None, &base, Mode::Shadow, Instant::now(), &named, &codes).with(Tune { diverge: 5, ..Tune::default() }, None);
        let run = |pages: Vec<u64>| std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pages.into_iter().for_each(|p| v.name(p * 4096, 1)))).map_err(|e| e.is::<Diverged>());
        v.new_pass();
        assert_eq!(run((0..5).collect()), Ok(()));
        assert_eq!(run(vec![5]), Err(true), "the 6th new page cuts the pass");
        v.new_pass();
        assert_eq!(run((0..6).chain(100..105).collect()), Ok(()), "the last pass's pages are not new");
        assert_eq!(run(vec![105]), Err(true));
        drop(v);
        drop(base);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Reader threads read each queued page in (blocking pread, at most `readers` in
    /// flight) and skip the pages queued for an execution that already ended.
    #[test]
    fn readers_read_pages_in_and_skip_ended_blocks() {
        let Some((dir, st, _)) = fuji("rd") else { return };
        drop_base(&st);
        let st = RwLock::new(st);
        let base = st.read().unwrap().base_arc();
        let len = std::fs::metadata(base.path()).unwrap().len();
        let n = (len / 4096).min(10);
        let tune = Tune { readers: 2, ..Tune::default() };
        std::thread::scope(|s| {
            let tx = start_readers(s, tune);
            let clock = Arc::new(Clock::new());
            let (named, codes) = (RefCell::default(), RefCell::default());
            let v = View::new(&st, Some(&clock), None, &base, Mode::On, Instant::now(), &named, &codes).with(tune, Some(&tx));
            v.new_pass();
            for i in 0..n {
                v.name(i * 4096, 0);
            }
            let t = Instant::now();
            while clock.rd[RD_DONE].load(Ordering::Relaxed) < n as u32 && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(clock.rd[RD_DONE].load(Ordering::Relaxed), n as u32);
            assert_eq!(clock.rd[RD_INFLIGHT].load(Ordering::Relaxed), 0);
            assert!((0..n).all(|i| base.page_resident(i * 4096)), "the pages are in the page cache");
            // an ended execution: its queued pages are skipped
            let ended = Arc::new(Clock::new());
            ended.set_end();
            for i in 0..3 {
                tx.send(Req { off: i * 4096, base: base.clone(), clock: ended.clone() }).unwrap();
            }
            let t = Instant::now();
            while ended.rd[RD_SKIPPED].load(Ordering::Relaxed) < 3 && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!((ended.rd[RD_SKIPPED].load(Ordering::Relaxed), ended.rd[RD_DONE].load(Ordering::Relaxed)), (3, 0));
            drop(v);
            drop(tx);
        });
        drop(base);
        drop(st);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn modes_parse() {
        assert_eq!(Mode::parse("off").unwrap(), Mode::Off);
        assert_eq!(Mode::parse("shadow").unwrap(), Mode::Shadow);
        assert_eq!(Mode::parse("on").unwrap(), Mode::On);
        assert!(Mode::parse("yes").is_err());
        assert_eq!(Mode::default(), Mode::Off);
    }
}
