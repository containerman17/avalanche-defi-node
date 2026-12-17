//! The block loop.

use crate::base::{CodeCache, Hashes, StoreBase};
use crate::source::Source;
use crate::writes::{self, Touched};
use alloy_primitives::{keccak256, Address, B256, U256};
use anyhow::{anyhow, bail, ensure, Context, Result};
use sae::gastime::GasTime;
use sae::header::{CBlock, CHeader};
use sae::net::Net;
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::sync::RwLock;
use std::time::Instant;
use store::snapshot::SnapHeader;
use store::{hex, Store};

pub struct Cfg {
    pub net: Net,
    /// last block to run (None: until the source has no next block; with RPC, follow)
    pub to: Option<u64>,
    /// follow the tip: wait for the next block instead of stopping
    pub follow: bool,
    /// fold the overlay into a new base every this many blocks (0: never)
    pub fold_every: u64,
    /// check every header root through the SAE mapping (off only for partial stores)
    pub header_roots: bool,
    /// print one line per block
    pub per_block: bool,
    /// following: ms between polls of the source for the next block
    pub poll_ms: u64,
}

#[derive(Default)]
pub struct Report {
    pub blocks: u64,
    pub txs: u64,
    pub roots_checked: u64,
    pub exec_ms: Vec<f64>,
    pub writes_ms: Vec<f64>,
    pub store_ms: Vec<f64>,
    /// blocks taken at the tip: ms from the source having it to the root done, and from the
    /// header time to the root done
    pub tip_ms: Vec<f64>,
    pub tip_hdr_ms: Vec<f64>,
    /// buddy source, live blocks: ms from the buddy's recvNs (block frame received) to the
    /// root done, and from the block coming out of the client as final to the root done
    pub buddy_ms: Vec<f64>,
    pub final_ms: Vec<f64>,
    pub wall_s: f64,
}

/// Set by SIGTERM / SIGINT: the loop stops between blocks.
pub static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn stopping() -> bool {
    STOP.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn q(v: &[f64]) -> (f64, f64, f64, f64) {
    if v.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let at = |p: f64| s[((s.len() - 1) as f64 * p).round() as usize];
    (at(0.5), at(0.99), s[s.len() - 1], s.iter().sum::<f64>() / s.len() as f64)
}

impl Report {
    pub fn summary(&self) -> String {
        let f = |name: &str, v: &[f64]| {
            let (a, b, c, d) = q(v);
            format!("{name} p50 {a:.3} p99 {b:.3} max {c:.3} mean {d:.3}")
        };
        format!(
            "NODE {} blocks, {} txs, {} header roots checked, {:.1} s; ms per block: {}; {}; {}",
            self.blocks,
            self.txs,
            self.roots_checked,
            self.wall_s,
            f("exec", &self.exec_ms),
            f("write set", &self.writes_ms),
            f("store apply+root", &self.store_ms)
        ) + &format!("; {} blocks at the tip: {}; {}", self.tip_ms.len(), f("done after the source had it", &self.tip_ms), f("done after the header time", &self.tip_hdr_ms))
            + &format!("; {} live buddy blocks: {}; {}", self.buddy_ms.len(), f("done after the buddy's recvNs", &self.buddy_ms), f("done after final at the client", &self.final_ms))
    }
}

/// The chain tip as the node holds it: the last block applied, and the gas clock after it
/// (the next block's base fee comes from it).
#[derive(Clone)]
pub struct Tip {
    pub height: u64,
    pub hash: B256,
    pub header: CHeader,
    pub clock: GasTime,
    /// wall ns (CLOCK_REALTIME) when this block's root was done here
    pub done_ns: u64,
}

/// A hook called with a read lock on the store: once at the start (None: the store's own
/// height is the tip) and after every block (the block and what it touched), when the
/// block's writes, fold switch and settle are done. An error stops the run. Readers on
/// other threads take the same lock between blocks; the loop takes the write lock only
/// for a header root check + settle and for applying a block.
pub type Check<'a> = dyn FnMut(&Store, Option<(&CBlock, &std::sync::Arc<Touched>)>, &Tip) -> Result<()> + 'a;

pub(crate) fn gas_log_path(store: &Store) -> std::path::PathBuf {
    store.config().dir.join("node-gas.txt")
}

pub(crate) fn read_gas_log(store: &Store) -> BTreeMap<u64, u64> {
    let s = std::fs::read_to_string(gas_log_path(store)).unwrap_or_default();
    s.lines().filter_map(|l| l.split_once(' ')).filter_map(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?))).collect()
}

// A process killed inside a gas append can leave an unterminated record for a future block.
// Keep the next complete record separate so it wins when the same height is executed again.
pub(crate) fn open_gas_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::FileExt;
    let mut f = std::fs::OpenOptions::new().create(true).read(true).append(true).open(path)?;
    let len = f.metadata()?.len();
    if len != 0 {
        let mut last = [0];
        f.read_exact_at(&mut last, len - 1)?;
        if last != [b'\n'] {
            f.write_all(b"\n")?;
        }
    }
    Ok(f)
}

struct Blocks<'a> {
    src: &'a Source,
    cache: BTreeMap<u64, CBlock>,
}

impl Blocks<'_> {
    /// Header and hash of block n (the block stays cached for take).
    fn peek(&mut self, n: u64) -> Result<Option<(CHeader, B256)>> {
        if !self.cache.contains_key(&n) {
            let Some(b) = self.src.block(n)? else { return Ok(None) };
            self.cache.insert(n, b);
            while self.cache.len() > 256 {
                self.cache.pop_first();
            }
        }
        Ok(self.cache.get(&n).map(|b| (b.header.clone(), b.hash)))
    }
    fn take(&mut self, n: u64) -> Result<Option<CBlock>> {
        if let Some(b) = self.cache.remove(&n) {
            return Ok(Some(b));
        }
        self.src.block(n)
    }
}

/// The gas clock after block `start`: seeded from the first later header whose marker names
/// a height s <= start, then stepped to `start` with the logged gas of s+1..=start.
fn seed_clock(bl: &mut Blocks, start: u64, gas: &BTreeMap<u64, u64>, st: &RwLock<Store>, net: Net) -> Result<GasTime> {
    let mut headers: BTreeMap<u64, CHeader> = BTreeMap::new();
    for n in start.saturating_sub(64)..=start + 64 {
        match bl.peek(n)? {
            Some((h, _)) => {
                headers.insert(n, h);
            }
            None if n > start => break,
            None => {}
        }
    }
    ensure!(crate::db::check_firewood(&st.read().unwrap(), net, &headers)?, "no accepted settlement for Firewood checkpoint {start}");
    seed_from(&headers, start, gas)
}

/// The seed over the headers at hand (heights start-64 ..= start+64 are looked at).
pub(crate) fn seed_from(headers: &BTreeMap<u64, CHeader>, start: u64, gas: &BTreeMap<u64, u64>) -> Result<GasTime> {
    for s in (start.saturating_sub(64)..=start).rev() {
        if !headers.contains_key(&s) || (s + 1..=start).any(|x| !gas.contains_key(&x) || !headers.contains_key(&x)) {
            continue;
        }
        if let Ok(mut c) = sae::clock::seed(headers, s) {
            for x in s + 1..=start {
                c = sae::clock::step(&c, &headers[&x], gas[&x])?.after;
            }
            return Ok(c);
        }
    }
    bail!("cannot seed the gas clock at {start}: no header in [{}, {}] settles a height with logged gas up to it", start.saturating_sub(64), start + 64)
}

/// Runs blocks store.height()+1 .. on the store. `snap`: the snapshot the store was
/// imported from (its header block is checked on the way). The store is shared: see Check.
pub fn run(st: &RwLock<Store>, src: &Source, cfg: &Cfg, snap: Option<&SnapHeader>, known_hashes: BTreeMap<u64, B256>, mut extra: Option<&mut Check>) -> Result<Report> {
    let t_start = Instant::now();
    let start = st.read().unwrap().height();
    let mut bl = Blocks { src, cache: BTreeMap::new() };
    let (parent_header, parent_hash) = bl.peek(start)?.ok_or_else(|| anyhow!("the source has no block {start} (the store's height)"))?;
    if let Some(s) = snap {
        if start == s.exec_height {
            ensure!(parent_hash.0 == s.exec_block_hash, "block {start} hash {} != the snapshot's exec_block_hash {}", parent_hash, hex(&s.exec_block_hash));
        }
    }
    let (gas_path, gas, fold_file) = {
        let s = st.read().unwrap();
        (gas_log_path(&s), read_gas_log(&s), s.config().dir.join("FOLD"))
    };
    let mut clock = seed_clock(&mut bl, start, &gas, st, cfg.net)?;
    if let Some(f) = extra.as_deref_mut() {
        let tip = Tip { height: start, hash: parent_hash, header: parent_header.clone(), clock, done_ns: buddy::clock::wall_ns() };
        f(&st.read().unwrap(), None, &tip).context("start check")?;
    }
    let mut gas_log = open_gas_log(&gas_path)?;
    let hashes = Hashes { known: std::cell::RefCell::new(known_hashes), fallback: Box::new(move |n| src.hash(n)) };
    hashes.put(start, parent_hash);
    let codes = CodeCache::default();
    let mut prev = parent_header;
    let mut prev_hash = parent_hash;
    let mut rep = Report::default();
    let mut ring: VecDeque<std::sync::Arc<Touched>> = VecDeque::new();
    let mut verified = crate::db::initial_verified(&st.read().unwrap(), &prev, start)?;
    let mut start_checked = false;
    let mut waited = false;
    let mut n = start + 1;
    let mut fold_t: Option<(u64, Instant)> = None;
    // test rig only: NODE_PACE_MS sleeps between blocks, so a replay runs at about the tip's pace
    let pace = std::env::var("NODE_PACE_MS").ok().and_then(|x| x.parse::<u64>().ok()).filter(|&x| x > 0);
    loop {
        if let Some(p) = pace {
            std::thread::sleep(std::time::Duration::from_millis(p));
        }
        if cfg.to.is_some_and(|t| n > t) || stopping() {
            break;
        }
        let Some(blk) = bl.take(n)? else {
            if cfg.follow && !stopping() {
                waited = true;
                std::thread::sleep(std::time::Duration::from_millis(cfg.poll_ms));
                continue;
            }
            break;
        };
        // at the tip: the block was waited for, so it appeared at the source just now
        let seen = waited.then(Instant::now);
        waited = false;
        let h = &blk.header;
        ensure!(h.parent_hash == prev_hash, "block {n}: parent hash {} != hash of {} {}", h.parent_hash, n - 1, prev_hash);
        if let Some(s) = snap {
            if n == s.header_height {
                ensure!(blk.hash.0 == s.header_hash, "block {n}: hash {} != the snapshot's header_hash {}", blk.hash, hex(&s.header_hash));
                ensure!(h.root.0 == s.state_root && h.settled().height == s.exec_height, "block {n}: root {} settled {} != the snapshot's state_root {} exec_height {}", h.root, h.settled().height, hex(&s.state_root), s.exec_height);
            }
        }
        // the header's root is the post-execution root of its settled block (already run)
        let mut checked = None;
        if cfg.header_roots {
            let mut store = st.write().unwrap();
            let owner = sae::settle::root_owner(h);
            ensure!(owner < n, "block {n}: synchronous header (root of itself): pre-SAE blocks are not supported");
            if owner > verified || (owner == start && !start_checked) {
                start_checked |= owner == start;
                let ours = store.root_at(owner).ok_or_else(|| anyhow!("block {n} carries the root of {owner}, which the store no longer keeps (lag over roots_kept)"))?;
                if ours != h.root.0 {
                    eprintln!("ROOT MISMATCH: header {n} carries the root of block {owner}: header {} ours {}", h.root, hex(&ours));
                    diff(&store, src, &ring, verified, owner);
                    bail!("wrong state root after block {owner} (header {n}): hard stop");
                }
                rep.roots_checked += 1;
                checked = Some(owner);
                if owner > verified {
                    verified = owner;
                    let t = Instant::now();
                    store.settle(owner)?;
                    let ms = t.elapsed().as_secs_f64() * 1e3;
                    if ms > 20.0 {
                        println!("SLOW settle({owner}) {ms:.1} ms before block {n} (log fsync, or a folded base becoming the manifest's and old files deleted)");
                    }
                }
            }
        }
        // the gas clock gives the base fee this block executes with
        let mut c = clock;
        let (unix, nanos) = h.block_time();
        c.before_block(unix, nanos);
        let base_fee = c.price();
        let ru0 = thread_rusage();
        let t0 = Instant::now();
        let store = st.read().unwrap();
        let base = StoreBase { store: &*store, hashes: &hashes, codes: &codes };
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sae::run::execute(cfg.net, &blk, base_fee, prev.time, base)));
        let out = match out {
            Ok(o) => o?,
            Err(p) => bail!("block {n}: {}", p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "panic".into())),
        };
        let t1 = Instant::now();
        let ru1 = thread_rusage();
        let (w, touched) = writes::build(&out.db, &*store, n, blk.hash.0)?;
        let touched = std::sync::Arc::new(touched);
        let gas_consumed = out.gas_consumed;
        drop(out);
        drop(store);
        let t2 = Instant::now();
        clock = sae::clock::step(&clock, h, gas_consumed)?.after;
        let mut store = st.write().unwrap();
        gas_log.write_all(format!("{n} {gas_consumed}\n").as_bytes())?;
        store.set_block_time(n, blk.header.time);
        let root = if store.archive() {
            // archive mode keeps the raw block bytes in the log record (re-encoded: this
            // path's sources hand decoded blocks)
            let txs: Vec<alloy_primitives::Bytes> = blk.txs.iter().map(|t| alloy_primitives::Bytes::copy_from_slice(&t.raw)).collect();
            let raw = sae::header::encode_block(&blk.header, &txs, blk.version, &blk.ext_data);
            store.apply_block_raw(&w, &raw)?
        } else {
            store.apply_block(&w)?
        };
        let t3 = Instant::now();
        if cfg.fold_every > 0 && n % cfg.fold_every == 0 {
            store.request_fold_by("every");
        }
        // a FOLD file in the db dir asks for one fold (frozen at the next epoch end)
        if !store.is_firewood() && fold_t.is_none() && fold_file.exists() {
            std::fs::remove_file(&fold_file)?;
            if !store.request_fold_by("file") {
                println!("FOLD file after block {n}: a fold is already requested or running, ignored");
            }
        }
        if fold_t.is_none() && store.fold_running() {
            fold_t = Some((n, Instant::now()));
            println!("FOLD frozen at block {n}: merging on a side thread");
        }
        let tp = Instant::now();
        let switched = store.poll_fold(false)?;
        if switched {
            let pause = tp.elapsed().as_secs_f64() * 1e3;
            let (_, t) = fold_t.take().unwrap_or((n, tp));
            // the new base (after a resumed fold the first block seen folding is later)
            let fb = store.base_height();
            println!("FOLD switched after block {n}: base of block {fb}, fold wall {:.1} s, switch pause {pause:.1} ms (between blocks: join + root check {:.1}, swap {:.1}, commit {:.1}), {} MB kept cached (source was cached), old base {} MB punched in {} pieces, disk peak {} MB, fold thread {:.1} s", t.elapsed().as_secs_f64(), store.stats.switch_ms[0], store.stats.switch_ms[1], store.stats.switch_ms[2], store.stats.fold_cache.kept >> 20, store.stats.fold_cache.punched >> 20, store.stats.fold_cache.pieces, store.stats.fold_cache.peak_disk >> 20, store.stats.fold_cache.ms / 1e3);
        }
        if !cfg.header_roots && n % 64 == 0 {
            store.settle(n)?;
        }
        drop(store);
        if let Some(f) = extra.as_deref_mut() {
            let tip = Tip { height: n, hash: blk.hash, header: blk.header.clone(), clock, done_ns: buddy::clock::wall_ns() };
            f(&st.read().unwrap(), Some((&blk, &touched)), &tip).with_context(|| format!("block {n} check"))?;
        }
        let (e, wr, st) = ((t1 - t0).as_secs_f64() * 1e3, (t2 - t1).as_secs_f64() * 1e3, (t3 - t2).as_secs_f64() * 1e3);
        let mut lag = String::new();
        if let Some((r, fin, false)) = src.recv(n) {
            let now = buddy::clock::wall_ns() as f64;
            let (ms, fms) = ((now - r as f64) / 1e6, (now - fin as f64) / 1e6);
            rep.buddy_ms.push(ms);
            rep.final_ms.push(fms);
            lag += &format!(" buddy: done {ms:.1} ms after recvNs, {fms:.2} ms after final");
        }
        if rep.blocks == 0 {
            println!("FIRST block {n} done {:.2} s after the run started (store opened before)", t_start.elapsed().as_secs_f64());
        }
        if let Some(seen) = seen {
            let after_seen = seen.elapsed().as_secs_f64() * 1e3;
            let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as f64;
            let hdr_ms = h.time_milliseconds.map_or(h.time as f64 * 1e3, |m| m as f64);
            rep.tip_ms.push(after_seen);
            rep.tip_hdr_ms.push(now_ms - hdr_ms);
            lag += &format!(" tip: done {after_seen:.1} ms after the source had it, {:.0} ms after the header time", now_ms - hdr_ms);
        } else if let Some(t) = src.tip() {
            lag += &format!(" behind {} blocks", t.saturating_sub(n));
        }
        if cfg.per_block {
            println!(
                "BLOCK {n} txs {} accts {} slots {} exec {e:.3} ms writes {wr:.3} ms store {st:.3} ms root {} {}{}{} exec_majflt {} exec_invcsw {}",
                blk.txs.len(),
                touched.accounts.len(),
                touched.slots.len(),
                &hex(&root)[..16],
                checked.map(|o| format!("header root of {o} ok")).unwrap_or_default(),
                lag,
                if fold_t.is_some() { " folding" } else { "" },
                ru1.0 - ru0.0,
                ru1.1 - ru0.1
            );
        }
        rep.exec_ms.push(e);
        rep.writes_ms.push(wr);
        rep.store_ms.push(st);
        rep.blocks += 1;
        rep.txs += blk.txs.len() as u64;
        hashes.put(n, blk.hash);
        ring.push_back(touched);
        while ring.len() > 256 {
            ring.pop_front();
        }
        prev = blk.header;
        prev_hash = blk.hash;
        n += 1;
    }
    gas_log.flush()?;
    rep.wall_s = t_start.elapsed().as_secs_f64();
    Ok(rep)
}

/// Prints the first account (fields, then written slots) whose value differs from the
/// chain's at the store's height, over everything touched after `verified`. Without RPC it
/// prints what block `owner` touched, with our values.
fn diff(store: &Store, src: &Source, ring: &VecDeque<std::sync::Arc<Touched>>, verified: u64, owner: u64) {
    let at = store.height();
    let ours_acct = |a: &Address| store.account(&a.0 .0).ok().flatten();
    let Some(rpc) = src.rpc() else {
        eprintln!("no RPC source: the chain's values are not available; accounts touched (block {owner}, or the first block run), our values now (height {at}):");
        let pick = if ring.iter().any(|t| t.height == owner) { owner } else { ring.front().map_or(owner, |t| t.height) };
        for t in ring.iter().filter(|t| t.height == pick) {
            eprintln!(" block {pick}:");
            for a in t.accounts.iter().take(40) {
                eprintln!("  {a}: {:?}", ours_acct(a));
            }
        }
        return;
    };
    let tag = format!("{at:#x}");
    let mut accts: Vec<Address> = Vec::new();
    let mut slots: Vec<(Address, U256)> = Vec::new();
    for t in ring.iter().filter(|t| t.height > verified) {
        for a in &t.accounts {
            if !accts.contains(a) {
                accts.push(*a);
            }
        }
        for s in &t.slots {
            if !slots.contains(s) {
                slots.push(*s);
            }
        }
    }
    eprintln!("comparing {} accounts and {} slots touched in ({verified}, {at}] with the chain at {at}", accts.len(), slots.len());
    for a in &accts {
        let r = rpc.batch(&[("eth_getBalance", json!([a, tag])), ("eth_getTransactionCount", json!([a, tag])), ("eth_getCode", json!([a, tag]))]);
        let Ok(r) = r else {
            eprintln!("  rpc failed for {a}: {}", r.err().unwrap());
            return;
        };
        let bal = U256::from_str_radix(r[0].as_str().unwrap_or("0x0").trim_start_matches("0x"), 16).unwrap_or_default();
        let nonce = sae::rpc::hex_u64(&r[1]).unwrap_or(u64::MAX);
        let code: alloy_primitives::Bytes = r[2].as_str().unwrap_or("0x").parse().unwrap_or_default();
        let ch = if code.is_empty() { B256::from(store::EMPTY_CODE) } else { keccak256(&code) };
        let o = ours_acct(a);
        let (ob, on, oc) = o.map(|x| (U256::from_be_bytes(x.balance), x.nonce, B256::from(x.code_hash))).unwrap_or((U256::ZERO, 0, B256::from(store::EMPTY_CODE)));
        if (ob, on, oc) != (bal, nonce, ch) {
            eprintln!("FIRST DIFFERING ACCOUNT {a} (keccak {}):", hex(&keccak256(a).0));
            eprintln!("  ours : balance {ob} nonce {on} code_hash {oc} multicoin {:?} (present {})", o.map(|x| x.multicoin), o.is_some());
            eprintln!("  chain: balance {bal} nonce {nonce} code_hash {ch}");
            return;
        }
        let mine: Vec<&(Address, U256)> = slots.iter().filter(|(x, _)| x == a).collect();
        for (_, k) in mine {
            let v = rpc.call("eth_getStorageAt", json!([a, format!("{k:#066x}"), tag])).ok().and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
            let cv = U256::from_str_radix(v.trim_start_matches("0x"), 16).unwrap_or_default();
            let ov = store.storage(&a.0 .0, &k.to_be_bytes::<32>()).map(U256::from_be_bytes).unwrap_or_default();
            if cv != ov {
                eprintln!("FIRST DIFFERING ACCOUNT {a}: slot {k:#066x} ours {ov:#x} chain {cv:#x} (fields equal)");
                return;
            }
        }
    }
    eprintln!("every touched account and written slot equals the chain at {at}: the difference is elsewhere (storage not written by these blocks, or the multicoin flag)");
}

/// This thread's (major page faults, involuntary context switches) so far.
pub(crate) fn thread_rusage() -> (i64, i64) {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut ru) };
    (ru.ru_majflt, ru.ru_nivcsw)
}
