//! The DeFi node (one process: state, EVM, follow, notify, prefetch, archive, HTTP).
//!
//!   A Firewood 9000 checkpoint in `--db DIR` opens directly. Fold and flat base prefetch
//!   settings apply only to flat databases. Both backends use the same archive format.
//!   `--buddy URL` (buddy protocol v1): the layered node loop (node::layers::run_layers:
//!   every block executed at once as a layer, persisted on accepted); `--native`: the same layered loop on the native follower (no Go
//!   buddy: P-Chain, Snowman, network in this process; follower state in
//!   `--native-dir DIR`, default DB-follower; live blocks that fail execution are
//!   refused, not a hard stop, unless they become final); `--native-tx-file PATH`
//!   sends each new hex line of PATH (a signed raw tx) through the follower's tx out
//!   (TXOUT / TXLAND lines); the node's one HTTP port (`--http-host`, default
//!   127.0.0.1, `--http-port`, default 9660; always on) serves /metrics, /health and the
//!   local read API (/v0/pheight, /v0/validators, /v0/heads; no /v0/proposers);
//!   `--native-sock` is gone (the Unix socket was replaced by the HTTP port) and stops the start;
//!   `--native --net mainnet` follows mainnet and needs `--allow-mainnet` too (no
//!   mainnet start by a typo);
//!   `--dq-log` prints one DQ line per puller query answer (off by default, about 430 MB a day); `--rpc URL` / `--buddy-v0 URL`: the old loop (node::run::run).
//!   `defi-node node ...` runs the node loop (header roots checked, a wrong root
//!   writes DIR/HALT and exits 2, no start while DIR/HALT exists, SIGTERM stops between
//!   blocks). Unknown flags are ignored.
//!   `--keep-days-history N` (default 99999, 0 = pruned): archive mode, log records keep
//!   old values and block bytes, sealed log sections are kept with a side index
//!   (store/src/archive.rs) while their last block is at most N days of block time older
//!   than the newest (`--archive` is accepted, no effect); `--fold-mem-mb N` folds when the RAM
//!   overlay passes N MB (default 256, 0 off), `--fold-log-mb N` when the log sections in
//!   DIR above the base pass N MB (default 4096, 0 off), `--fold-every N` also asks for a fold every
//!   N blocks (default 0, also in archive mode), `--fold-daily` once a day of block time; `--section-every N` cuts a section
//!   without a fold (default 60000), `--archive-dir DIR` takes the sealed sections at or
//!   below the base (node::db::archive_on). `--replay-check-every-block`: the restart
//!   replay checks every logged block's root (slow); default: one check per epoch end.
//!   `--prefetch off|shadow|on` (default off; the layered loop only): the speculative block
//!   prefetch (node/src/prefetch.rs): `shadow` only probes the page cache and logs what a
//!   prefetch would have covered (PREFETCH lines), `on` also reads the named pages.
//!   Mode on, for A/B (defaults: the plain behaviour): `--prefetch-readers K` (K reader
//!   threads doing one blocking pread each instead of fadvise; 0), `--prefetch-ioprio
//!   idle|be7|none` (their IO priority; idle), `--prefetch-gate G` (pages read per pass; 0:
//!   64), `--prefetch-grow` (that limit doubles each pass), `--prefetch-diverge D` (a pass
//!   naming more than D pages the last pass did not is cut; 0: never), `--prefetch-passes
//!   P` (3).

use alloy_primitives::B256;
use anyhow::{bail, Context, Result};
use avalanche_defi_node::shared::{Shared, Tip};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store::Store;

fn flag<'a>(a: &'a [String], k: &str) -> Option<&'a str> {
    a.iter().position(|x| x == k).and_then(|i| a.get(i + 1)).map(|s| s.as_str())
}
fn need<'a>(a: &'a [String], k: &str) -> Result<&'a str> {
    flag(a, k).with_context(|| format!("missing {k}"))
}
fn wall() -> u64 {
    buddy::clock::wall_ns()
}

/// tx hash -> (height, buddy status, wall ns) for every tx in a block seen
type Landed = Arc<Mutex<HashMap<B256, (u64, &'static str, u64)>>>;

/// Sends each new line of `path` (hex of a signed raw tx) through the native tx out;
/// prints TXOUT at the send (tip, per-peer write times) and TXLAND when the tx is in a
/// final block.
/// `--native-sched sched` (default: the scheduler library, fallback 200 ms)
/// or `aimed` (the old aimed poll at 50 ms, for A/B).
fn native_sched(a: &[String]) -> Result<Box<dyn follower::sched::Scheduler>> {
    Ok(match flag(a, "--native-sched").unwrap_or("sched") {
        "sched" => Box::new(scheduler::Scheduler::new(scheduler::Config::default())),
        "aimed" => Box::new(follower::sched::Aimed::default()),
        x => bail!("--native-sched {x}: give sched or aimed"),
    })
}

fn read_lines(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path).map(|s| s.lines().map(|l| l.trim().to_string()).collect()).unwrap_or_default()
}

/// Lines after the first `done`; a file shorter than `done` was truncated
/// (emptied and written again): all its lines are new. Advances `done`.
/// Returns the 1-based number of the first new line and the new lines.
fn new_lines<'a>(lines: &'a [String], done: &mut usize) -> (usize, &'a [String]) {
    if lines.len() < *done {
        *done = 0;
    }
    let n = (*done + 1, &lines[*done..]);
    *done = lines.len();
    n
}

fn tx_file(path: std::path::PathBuf, out: follower::TxOut, landed: Landed) {
    std::thread::Builder::new()
        .name("txfile".into())
        .spawn(move || {
            // start at the end: lines already in the file at start (sent by an
            // earlier run) are not sent again
            let mut done = read_lines(&path).len();
            println!("TXFILE {} starts after line {done}", path.display());
            let mut sent: Vec<(B256, u64, u64)> = vec![];
            loop {
                std::thread::sleep(Duration::from_millis(50));
                let lines = read_lines(&path);
                let (first, new) = new_lines(&lines, &mut done);
                for (i, l) in new.iter().enumerate() {
                    let ln = first + i;
                    // "LEAD_MS HEX": through the scheduler's pusher; "HEX": rule R now
                    let (lead, hx) = match l.split_once(' ') {
                        Some((a, b)) => (a.parse::<u64>().ok(), b.trim()),
                        None => (None, l.as_str()),
                    };
                    let raw: Vec<u8> = match alloy_primitives::hex::decode(hx.trim_start_matches("0x")) {
                        Ok(r) => r,
                        Err(e) => {
                            println!("TXOUT line {ln}: not hex: {e}");
                            continue;
                        }
                    };
                    let t = wall();
                    if let Some(ms) = lead {
                        match out.send_tx_lead(&raw, ms * 1_000_000) {
                            Ok((h, id)) => {
                                println!("TXSUBMIT {} lead_ms {ms} pusher_id {id} at {t}", B256::from(h));
                                sent.push((B256::from(h), 0, t));
                            }
                            Err(e) => println!("TXOUT line {ln}: {e:#}"),
                        }
                        continue;
                    }
                    match out.send_tx(&raw) {
                        Ok(s) => {
                            let w: Vec<String> = s.writes.iter().map(|(p, ns)| format!("{p}:{}", if *ns == 0 { -1 } else { (*ns as i64 - t as i64) / 1000 })).collect();
                            println!("TXOUT {} tip {} at {t} writes_us {}", B256::from(s.hash), s.tip, w.join(","));
                            sent.push((B256::from(s.hash), s.tip, t));
                        }
                        Err(e) => println!("TXOUT line {ln}: {e:#}"),
                    }
                }
                let l = landed.lock().unwrap();
                sent.retain(|(h, tip, t)| match l.get(h) {
                    Some((height, _, w)) => {
                        println!("TXLAND {h} sent at tip {tip} landed {height} (tip+{}) final {} ms after the send", height.saturating_sub(*tip), (*w as i64 - *t as i64) / 1_000_000);
                        false
                    }
                    None => true,
                });
            }
        })
        .expect("txfile thread");
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let net = sae::net::Net::parse(flag(&a, "--net").unwrap_or("fuji"));
    let mode = a.get(1).cloned().unwrap_or_default();
    // the native follower on mainnet needs a second, explicit flag (no mainnet start by
    // a typo in --net); checked before the db opens
    let allow_mainnet = a.iter().any(|x| x == "--allow-mainnet");
    if net == sae::net::Net::Mainnet && a.iter().any(|x| x == "--native") && !allow_mainnet {
        bail!("--native --net mainnet needs --allow-mainnet");
    }
    if a.iter().any(|x| x == "--native-sock") {
        bail!("--native-sock is gone: the proxy calls /v0/... on the HTTP port now (--http-host, --http-port, default 127.0.0.1:9660)");
    }
    let http_addr: std::net::SocketAddr = format!("{}:{}", flag(&a, "--http-host").unwrap_or("127.0.0.1"), flag(&a, "--http-port").unwrap_or("9660")).parse().context("--http-host / --http-port")?;
    if mode != "node" {
        bail!("usage: defi-node node ... (see the file header)");
    }
    // the node unit's rules: a wrong root leaves DIR/HALT, no start while it exists, exit 2
    let db = Path::new(need(&a, "--db")?).to_path_buf();
    let halt = db.join("HALT");
    if halt.exists() {
        eprintln!("HALT: {} exists (a wrong root stopped this node): not starting", halt.display());
        std::process::exit(2);
    }
    extern "C" fn on_signal(_: libc::c_int) {
        node::run::STOP.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as usize);
        libc::signal(libc::SIGINT, on_signal as *const () as usize);
    }
    let quiet = a.iter().any(|x| x == "--quiet");
    let native = a.iter().any(|x| x == "--native");
    let src = match (flag(&a, "--rpc"), flag(&a, "--buddy"), flag(&a, "--buddy-v0"), native) {
        (Some(u), None, None, false) => Some(node::source::Source::rpc_url(u)),
        (None, None, Some(u), false) => Some(node::source::Source::Buddy(node::source::BuddySource::new(u))),
        (None, Some(_), None, false) | (None, None, None, true) => None,
        _ => bail!("give one of --rpc URL, --buddy URL (protocol v1, layers), --native or --buddy-v0 URL"),
    };
    let prefetch = node::prefetch::Mode::parse(flag(&a, "--prefetch").unwrap_or("off"))?;
    let mut tune = node::prefetch::Tune::default();
    let num = |k: &str, d: u32| -> Result<u32> { flag(&a, k).map_or(Ok(d), |x| x.parse().with_context(|| format!("{k} {x}"))) };
    tune.readers = num("--prefetch-readers", tune.readers)?;
    tune.gate = num("--prefetch-gate", tune.gate)?;
    tune.diverge = num("--prefetch-diverge", tune.diverge)?;
    tune.passes = num("--prefetch-passes", tune.passes)?;
    tune.grow = a.iter().any(|x| x == "--prefetch-grow");
    if let Some(x) = flag(&a, "--prefetch-ioprio") {
        tune.ioprio = node::prefetch::Ioprio::parse(x)?;
    }
    if prefetch != node::prefetch::Mode::Off && src.is_some() {
        bail!("--prefetch needs the layered loop (--buddy URL or --native)");
    }
    let snap_path = Path::new(if store::Config::is_firewood_dir(&db)? {
        if prefetch != node::prefetch::Mode::Off {
            bail!("Firewood has no flat base pages for --prefetch");
        }
        if store::Config::existing(&db)?.network_id != net.config().network_id as u64 {
            bail!("Firewood checkpoint network differs from {}", net.name());
        }
        "NONE"
    } else {
        need(&a, "--snap")?
    }).to_path_buf();
    let (mut store, snap) = match node::db::open_db(&snap_path, &db, a.iter().any(|x| x == "--replay-check-every-block")) {
        Err(e) if matches!(e.downcast_ref::<store::Error>(), Some(store::Error::RootMismatch { .. })) => {
            eprintln!("HALT: {e:#}");
            std::fs::write(&halt, format!("{e:#}\n"))?;
            std::process::exit(2);
        }
        result => result?,
    };
    // archive mode from --keep-days-history (default keep all, 0 = pruned); fold triggers: node::db::fold_flags (--fold-mem-mb, --fold-log-mb, --fold-every)
    node::db::archive_on(&mut store, &a)?;
    let fold_every = node::db::fold_flags(&mut store, &a)?;
    let sh = Shared::new(store);
    let landed: Landed = Arc::new(Mutex::new(HashMap::new()));
    let cfg = node::run::Cfg { net, to: None, follow: true, fold_every, header_roots: true, per_block: !quiet, poll_ms: 5 };
    let mut hook = |_: &Store, b: Option<(&sae::header::CBlock, &std::sync::Arc<node::writes::Touched>)>, t: &Tip| -> Result<()> {
        sh.publish(t);
        if let Some((b, _)) = b {
            let mut l = landed.lock().unwrap();
            for x in &b.txs {
                l.entry(x.hash).or_insert((t.height, "final", wall()));
            }
        }
        Ok(())
    };
    let mut sampler = None;
    let r = match &src {
        Some(src) => node::run::run(&sh.store, src, &cfg, snap.as_ref(), std::collections::BTreeMap::new(), Some(&mut hook)).map(|r| r.summary()),
        None => {
            // protocol v1: every block executed at once as a layer, persisted on accepted
            let mut lc = node::layers::LCfg::new(net);
            lc.per_block = !quiet;
            lc.fold_every = fold_every;
            lc.prefetch = prefetch;
            lc.prefetch_tune = tune;
            // the seed window's block hashes into Shared::hashes
            lc.seed_hashes = Some(sh.hashes.clone());
            if native {
                let fnet = match net {
                    sae::net::Net::Fuji => follower::network::Network::Fuji,
                    sae::net::Net::Mainnet => follower::network::Network::Mainnet,
                };
                lc.soft_verify = true;
                let dir = flag(&a, "--native-dir").map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from(format!("{}-follower", db.display())));
                let o = follower::follower::Opts { dir, chain: fnet.c_chain(), discovery: !a.iter().any(|x| x == "--no-discovery"), log: !quiet, net_log: a.iter().any(|x| x == "--net-log"), dq_log: a.iter().any(|x| x == "--dq-log"), p_snapshot: None, sched: Some(native_sched(&a)?), name_accepted: flag(&a, "--native-name") != Some("preferred"), p_beacons: None };
                let (mut feed, txout, shared) = follower::start_with(o, allow_mainnet)?;
                follower::serve_http(http_addr, &shared);
                sampler = Some(sample_store(sh.clone(), shared.clone())?);
                if let Some(p) = flag(&a, "--native-tx-file") {
                    tx_file(p.into(), txout, landed.clone());
                }
                node::layers::run_layers(&sh.store, &mut feed, &lc, snap.as_ref(), std::collections::BTreeMap::new(), Some(&mut hook)).map(|r| r.summary())
            } else {
                let mut feed = node::layers::BuddyFeed::new(need(&a, "--buddy")?, lc.idle);
                node::layers::run_layers(&sh.store, &mut feed, &lc, snap.as_ref(), std::collections::BTreeMap::new(), Some(&mut hook)).map(|r| r.summary())
            }
        }
    };
    let status = match r {
        Ok(report) => {
            println!("{report}");
            0
        }
        Err(e) => {
            eprintln!("HARD STOP at store height {}: {e:#}", sh.store.read().unwrap().height());
            if format!("{e:#}").contains("wrong state root") {
                std::fs::write(&halt, format!("{e:#}\n"))?;
                2
            } else {
                1
            }
        }
    };
    // Join the last reader before closing the WAL and the Firewood persistence worker.
    node::run::STOP.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(handle) = sampler {
        let _ = handle.join();
    }
    let close = match Arc::try_unwrap(sh) {
        Ok(sh) => sh.store.into_inner().unwrap().close().map_err(anyhow::Error::from),
        Err(sh) => Err(anyhow::anyhow!("store still in use at shutdown (height {})", sh.store.read().unwrap().height())),
    };
    if status != 0 {
        if let Err(e) = close {
            eprintln!("STORE CLOSE: {e:#}");
        }
        std::process::exit(status);
    }
    close?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{new_lines, read_lines};

    #[test]
    fn tx_file_starts_at_the_end() {
        let dir = std::env::temp_dir().join(format!("txfile-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("tx.txt");
        std::fs::write(&p, "20 0xaa\n20 0xbb\n").unwrap();
        // start: the 2 old lines are skipped
        let mut done = read_lines(&p).len();
        assert_eq!(done, 2);
        assert!(new_lines(&read_lines(&p), &mut done).1.is_empty());
        // appended after start: sent once, with its line number
        std::fs::write(&p, "20 0xaa\n20 0xbb\n100 0xcc\n").unwrap();
        let l = read_lines(&p);
        let (first, n) = new_lines(&l, &mut done);
        assert_eq!((first, n.to_vec()), (3, vec!["100 0xcc".to_string()]));
        assert!(new_lines(&read_lines(&p), &mut done).1.is_empty());
        // emptied and written again: the new line is sent
        std::fs::write(&p, "0xdd\n").unwrap();
        let l = read_lines(&p);
        let (first, n) = new_lines(&l, &mut done);
        assert_eq!((first, n.to_vec()), (1, vec!["0xdd".to_string()]));
        // a missing file reads as empty
        std::fs::remove_file(&p).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        assert!(read_lines(&p).is_empty());
    }
}

/// The store's numbers for `/metrics`, about once a second: `try_read` only, so
/// a second the block path holds the store is skipped (the last numbers stay).
fn sample_store(sh: std::sync::Arc<Shared>, f: std::sync::Arc<follower::Shared>) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().name("store-metrics".into()).spawn(move || {
        let mut last: Option<follower::http::StoreNums> = None;
        while !node::run::STOP.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(1));
            let Ok(s) = sh.store.try_read() else { continue };
            let mut n = follower::http::StoreNums { height: s.height(), height_at_ns: 0, overlay_bytes: s.overlay_bytes(), live_bytes: s.live_bytes(), log_bytes: s.log_bytes(), fold_count: s.fold_count(), fold_requested: s.fold_requested(), fold_running: s.fold_running(), sections: 0, block_majflt: node::layers::BLOCK_MAJFLT.load(std::sync::atomic::Ordering::Relaxed) };
            let dir = s.config().dir.clone();
            drop(s);
            n.sections = store::wal::segments(&dir).map_or(0, |v| v.len() as u64);
            n.height_at_ns = match &last {
                Some(l) if l.height == n.height => l.height_at_ns,
                _ => avanet::now_ns(),
            };
            *f.store.lock().unwrap() = Some(n.clone());
            last = Some(n);
        }
    })
}
