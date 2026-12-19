use anyhow::{bail, ensure, Context, Result};
use avalanche_defi_node::{
    rpc,
    server::{Hub, Listener, State},
    snapshot,
};
use node::layers::{follow_until, STOP};
use sae::net::Net;
use std::{env, fs, path::PathBuf, sync::atomic::Ordering::Relaxed};
use store::{Config, Store};

// TODO after 2026-12-20: restore MAINNET_CATALOG for pruned nodes once
// the rolling checkpoint leaves room for catch-up on an 80 GB SSD.
const TEMPORARY_MAINNET_CHECKPOINT: &str =
    "https://pub-afa167e956d842b1906fe3338b43f643.r2.dev/mainnet/firewood9000/v2/temporary-until-2026-12-20/manifest.json";

const HELP: &str =
    "defi-node --db DIR [--firewood-dir DIR] [--socket PATH] [--archive [--from YYYY-MM-DD]]
          [--manifest PATH_OR_URL] [--net mainnet|fuji] [--allow-mainnet]
          [--p-snapshot PATH] [--quiet] [--serve-only] [--rpc IP:PORT]
          [--pause-node-and-copy-snapshots-to DIR]
defi-node snapshot --db STOPPED_DIR [--firewood-dir DIR] --out NEW_DIR [--index-only]

--firewood-dir puts firewood.db in a dedicated directory on another disk.
An empty mainnet directory downloads the December 19 checkpoint for pruned
nodes or the rolling catalog for archives. Override either with --manifest.
--pause-node-and-copy-snapshots-to requires an archive follower. Every three
chain days it closes the node, including the socket and RPC, copies the
checkpoint, then resumes. Completed UTC weeks are exported separately.";

#[derive(Default)]
struct Options {
    db: PathBuf,
    firewood: Option<PathBuf>,
    socket: PathBuf,
    rpc: Option<std::net::SocketAddr>,
    out: Option<PathBuf>,
    outbound: Option<PathBuf>,
    index_only: bool,
    net: Option<Net>,
    allow: bool,
    quiet: bool,
    offline: bool,
    archive: bool,
    from: Option<String>,
    manifest: Option<String>,
    p: Option<PathBuf>,
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1).peekable();
    if args.peek().is_none() {
        println!("{HELP}");
        return Ok(());
    }
    let export = args.peek().is_some_and(|a| a == "snapshot");
    if export {
        args.next();
    }
    let mut opt = Options::default();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .filter(|s| !s.starts_with("--") && !s.is_empty())
                .with_context(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{HELP}");
                return Ok(());
            }
            "--db" => opt.db = value()?.into(),
            "--firewood-dir" => opt.firewood = Some(value()?.into()),
            "--out" if export => opt.out = Some(value()?.into()),
            "--index-only" if export => opt.index_only = true,
            _ if export => bail!("unknown snapshot argument {arg}"),
            "--pause-node-and-copy-snapshots-to" => opt.outbound = Some(value()?.into()),
            "--rpc" => opt.rpc = Some(value()?.parse()?),
            "--socket" => opt.socket = value()?.into(),
            "--net" => {
                opt.net = Some(match value()?.as_str() {
                    "mainnet" => Net::Mainnet,
                    "fuji" => Net::Fuji,
                    n => bail!("unsupported network {n}"),
                })
            }
            "--allow-mainnet" => opt.allow = true,
            "--archive" => opt.archive = true,
            "--from" => opt.from = Some(value()?),
            "--manifest" => opt.manifest = Some(value()?),
            "--p-snapshot" => opt.p = Some(value()?.into()),
            "--quiet" => opt.quiet = true,
            "--serve-only" => opt.offline = true,
            _ => bail!("unknown argument {arg}\n{HELP}"),
        }
    }
    ensure!(!opt.db.as_os_str().is_empty(), "--db required");
    let firewood = opt.firewood.as_deref();
    if export {
        let out = opt.out.context("--out required")?;
        return snapshot::export(&opt.db, &out, !opt.index_only, firewood);
    }
    if opt.socket.as_os_str().is_empty() {
        opt.socket = opt.db.join("state.sock");
    }
    ensure!(
        opt.archive || opt.from.is_none(),
        "--from requires --archive"
    );
    ensure!(
        opt.outbound.is_none() || (opt.archive && !opt.offline),
        "--pause-node-and-copy-snapshots-to requires --archive and network follow"
    );
    if !opt.db.join("checkpoint.json").try_exists()? {
        let manifest = opt
            .manifest
            .clone()
            .or_else(|| env::var("ADN_MANIFEST").ok())
            .or_else(|| match (opt.net, opt.archive) {
                (Some(Net::Fuji), _) => None,
                (_, true) => Some(snapshot::MAINNET_CATALOG.to_owned()),
                (_, false) => Some(TEMPORARY_MAINNET_CHECKPOINT.to_owned()),
            })
            .context("supply --manifest PATH_OR_URL for Fuji")?;
        snapshot::restore_to(
            &opt.db,
            &manifest,
            opt.archive,
            opt.from.as_deref(),
            firewood,
        )?;
    }
    let mut cfg = Config::existing(&opt.db)?.with_firewood_dir(firewood)?;
    cfg.archive = opt.archive;
    let net = match cfg.network_id {
        1 => Net::Mainnet,
        5 => Net::Fuji,
        n => bail!("unsupported network {n}"),
    };
    ensure!(
        opt.net.is_none_or(|n| n == net),
        "network and checkpoint disagree"
    );
    ensure!(
        opt.offline || net != Net::Mainnet || opt.allow,
        "pass --allow-mainnet to follow mainnet"
    );
    ensure!(
        opt.archive || !opt.db.join("archive").try_exists()?,
        "archive present, restart with --archive"
    );
    extern "C" fn stop(_: libc::c_int) {
        STOP.store(true, Relaxed);
    }
    unsafe {
        libc::signal(libc::SIGINT, stop as *const () as usize);
        libc::signal(libc::SIGTERM, stop as *const () as usize);
    }
    let mut outbound = opt
        .outbound
        .as_deref()
        .map(|dir| snapshot::Outbound::open_with_firewood(&opt.db, dir, firewood))
        .transpose()?;
    while !STOP.load(Relaxed) {
        let mut db = Store::open(cfg.clone())?;
        let result = run(&mut db, &opt, net, outbound.as_mut());
        if let Err(e) = db.close() {
            bail!("Firewood close: {e}, run result: {result:?}");
        }
        if !result? || STOP.load(Relaxed) {
            break;
        }
        let result = outbound
            .as_mut()
            .context("unexpected checkpoint request")?
            .checkpoint();
        if STOP.load(Relaxed) {
            break;
        }
        result?;
    }
    Ok(())
}

fn run(
    db: &mut Store,
    opt: &Options,
    net: Net,
    mut outbound: Option<&mut snapshot::Outbound>,
) -> Result<bool> {
    let history = opt
        .archive
        .then(|| history::History::open(opt.db.join("archive")))
        .transpose()?;
    let state = State::new(db.finalized(), history)?;
    let hub = Hub::new(state, opt.db.clone());
    if let Some(queue) = outbound.as_deref_mut() {
        hub.recover(db, net)?;
        if STOP.load(Relaxed) {
            return Ok(false);
        }
        if queue.resume(hub.state.archive.as_ref().unwrap())? {
            return Ok(true);
        }
    }
    let mut network = if opt.offline {
        None
    } else {
        let fnet = match net {
            Net::Mainnet => follower::network::Network::Mainnet,
            Net::Fuji => follower::network::Network::Fuji,
        };
        let o = follower::follower::Opts {
            dir: opt.db.join("follower"),
            chain: fnet.c_chain(),
            discovery: true,
            log: !opt.quiet,
            net_log: false,
            dq_log: false,
            p_snapshot: opt.p.as_ref().map(fs::read).transpose()?,
            sched: Some(Box::new(scheduler::Scheduler::new(
                scheduler::Config::default(),
            ))),
            name_accepted: false,
            p_beacons: None,
        };
        Some(follower::start_observed(o, opt.allow, hub.clone())?)
    };
    let _socket = Listener::bind(
        &opt.socket,
        hub.clone(),
        network.as_ref().map(|(_, tx, _)| tx.clone()),
    )?;
    let _rpc = if let Some(addr) = opt.rpc {
        let service = rpc::Rpc::new(
            hub.state.clone(),
            net,
            opt.db.clone(),
            network.as_ref().map(|(_, tx, _)| tx.clone()),
        );
        let listener = rpc::Listener::bind(addr, service)?;
        eprintln!("JSON-RPC listening on {}", listener.local_addr());
        Some(listener)
    } else {
        None
    };
    eprintln!(
        "{} height {} socket {}",
        net.name(),
        db.height(),
        opt.socket.display()
    );
    if outbound.is_none() {
        hub.recover(db, net)?;
    }
    if let Some((feed, _, _)) = network.as_mut() {
        let result = follow_until(db, net, feed, hub.as_ref(), |parent, now| {
            match outbound.as_deref_mut() {
                Some(queue) => queue.finalized(hub.state.archive.as_ref().unwrap(), parent, now),
                None => Ok(false),
            }
        });
        let stopped = feed.stop();
        let due = result?;
        stopped?;
        return Ok(due);
    }
    while !STOP.load(Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Ok(false)
}
