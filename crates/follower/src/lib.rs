//! The native follower: the DeFi node as one Rust process without the Go
//! buddy. P-Chain from `pchain` (beacon rule, see `pfollow`), C-Chain blocks
//! through `avanet` and the `snowman` engine run as a stock non-validator,
//! handed to `node::layers` through [`FollowerFeed`].

mod events;
pub use events::{ArchiveMeta, BlockInfo, Forecast, ForecastSlot, Observer};
pub mod accids;
pub mod follower;
pub mod boot;
pub mod pengine;
pub mod pvm;
pub mod sample;
pub mod localapi;
pub mod http;
pub mod network;
pub mod sched;
pub mod txout;
pub mod wire;

use alloy_primitives::B256;
use anyhow::{anyhow, ensure, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use avanet::NodeId;
use buddy::Event as BEv;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub enum Cmd {
    Resume { from: u64, force: bool },
}

/// State the follower thread shares with tx out.
#[derive(Default)]
pub struct Shared {
    observer: Option<Arc<dyn Observer>>,
    target: Mutex<Option<events::Target>>,
    stopped: AtomicBool,
    pub net: Mutex<Option<Arc<dyn wire::Wire>>>,
    /// the follower's counters (refreshed about every second)
    pub stats: Mutex<follower::Counters>,
    /// the local API's view (P snapshot, new tips for `/v0/heads`)
    pub local: Arc<localapi::Local>,
    /// the follower thread's command queue (set by `start_on`)
    pub cmd: Mutex<Option<Sender<Cmd>>>,
    /// the puller thread
    pub pacer: Mutex<Option<Arc<sched::Pacer>>>,
    /// `/metrics` and `/health` (see [`http`]), swapped about every second
    pub metrics: Mutex<Arc<http::Metrics>>,
    /// the store's numbers for `/metrics`, set by the binary that owns the store
    pub store: Mutex<Option<http::StoreNums>>,
}

/// The node's HTTP port (see [`http`]): `/metrics`, `/health` and the mempool
/// proxy's `/v0/...` calls. The bound address, or None after one loud line when
/// the port is busy (the node runs on).
pub fn serve_http(addr: std::net::SocketAddr, shared: &Arc<Shared>) -> Option<std::net::SocketAddr> {
    http::serve(addr, shared.clone())
}

/// The layers' Feed over the follower thread.
pub struct FollowerFeed {
    shared: Arc<Shared>,
    thread: Option<std::thread::JoinHandle<Result<()>>>,
    rx: Receiver<BEv>,
    cmd: Sender<Cmd>,
    vtx: Sender<(B256, std::result::Result<(), String>)>,
}

impl Shared {
    fn stopping(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }
    fn archive(&self) -> Option<&dyn Observer> {
        self.observer.as_deref().filter(|o| o.wants_archive())
    }
    fn clear_target(&self) {
        self.target.lock().unwrap().take();
        if let Some(o) = &self.observer { o.unavailable(); }
    }
    fn stop(&self) {
        if self.stopped.swap(true, Ordering::Relaxed) { return }
        if let Some(pacer) = self.pacer.lock().unwrap().as_ref() { pacer.stop(); }
        if let Some(net) = self.net.lock().unwrap().as_ref() { net.stop(); }
    }
}

impl FollowerFeed {
    pub fn stop(&mut self) -> Result<()> {
        self.shared.stop();
        if let Some(handle) = self.thread.take() {
            handle.join().map_err(|_| anyhow!("follower thread panicked"))??;
        }
        Ok(())
    }
}

impl Drop for FollowerFeed {
    fn drop(&mut self) { let _ = self.stop(); }
}

impl node::layers::Feed for FollowerFeed {
    fn next(&mut self, timeout: Duration) -> Option<BEv> {
        match self.rx.recv_timeout(timeout) {
            Ok(e) => Some(e),
            Err(RecvTimeoutError::Timeout) => None,
            Err(_) => Some(BEv::Fatal("follower thread ended".into())),
        }
    }
    fn resume(&mut self, from: u64, force: bool) {
        let _ = self.cmd.send(Cmd::Resume { from, force });
    }
    fn verified(&mut self, hash: B256, r: std::result::Result<(), String>) {
        let _ = self.vtx.send((hash, r));
    }
}

#[derive(Clone)]
pub struct TxOut {
    shared: Arc<Shared>,
    chain: avanet::Id,
}

/// One send: the tx hash, the tip height the targets came from, and per
/// target the write time (CLOCK_REALTIME ns, 0 = not connected).
#[derive(Debug, Clone)]
pub struct Sent {
    pub hash: [u8; 32],
    pub tip: u64,
    pub writes: Vec<(NodeId, u64)>,
}

impl TxOut {
    /// The writer may have switched wrappers before the new forecast reached observers.
    pub fn is_preferred(&self, id: [u8; 32], child_p_height: u64) -> bool {
        !self.shared.stopping() && self.shared.target.lock().unwrap().as_ref()
            .is_some_and(|t| t.head.id == id && t.child_p_height == child_p_height)
    }

    pub fn send_tx(&self, raw: &[u8]) -> Result<Sent> {
        self.submit(&[raw])
    }

    /// One ordered PushGossip to exactly the proposer eligible now. A
    /// successful socket write does not imply receipt, inclusion or atomicity.
    pub fn submit(&self, raws: &[&[u8]]) -> Result<Sent> {
        let app = txout::checked_batch(self.chain, raws)?;
        let net = self.shared.net.lock().unwrap().clone().ok_or_else(|| anyhow!("network not started"))?;
        let target = self.shared.target.lock().unwrap().clone().ok_or_else(|| anyhow!("no preferred tip yet"))?;
        ensure!(!self.shared.stopping(), "follower stopped");
        let slot = target.next(self.chain, avanet::now_ns() / 1_000_000).ok_or_else(|| anyhow!("no next proposer"))?;
        let peer = NodeId(slot.proposer);
        let writes = net.app_gossip(&[peer], self.chain, &app);
        ensure!(matches!(&writes[..], [(p, ns)] if *p == peer && *ns > 0), "next proposer {peer} unavailable");
        Ok(Sent { hash: txout::tx_hash(raws.last().unwrap()), tip: target.head.height, writes })
    }

    /// One guarded batch. Err is a refusal before writing. Ok(None) is ambiguous.
    pub fn submit_for(&self, raws: &[&[u8]], parent: [u8; 32], proposer: [u8; 20], slot: u64) -> Result<Option<u64>> {
        let app = txout::checked_batch(self.chain, raws)?;
        let net = self.shared.net.lock().unwrap().clone().ok_or_else(|| anyhow!("network not started"))?;
        let ready = || {
            let target = self.shared.target.lock().unwrap();
            let Some(t) = target.as_ref() else { return false };
            !self.shared.stopping() && t.head.hash == parent &&
                t.next(self.chain, avanet::now_ns() / 1_000_000)
                    .is_some_and(|s| s.proposer == proposer && s.slot == slot)
        };
        let at = net.gossip_if(NodeId(proposer), self.chain, &app, &ready)
            .ok_or_else(|| anyhow!("turn changed or proposer unavailable"))?;
        Ok((at != 0).then_some(at))
    }

    /// The smoothed round trip to a peer (ns), from the connection.
    pub fn rtt(&self, peer: &NodeId) -> Option<u64> {
        self.shared.net.lock().unwrap().clone()?.rtt(peer)
    }

    /// (connected stake share, validator peers up, validators) from the last `/metrics` swap.
    pub fn connected(&self) -> (f64, u64, u64) {
        let m = self.shared.metrics.lock().unwrap().clone();
        (m.connected_share(), m.peers_up_validators, m.validators)
    }

    /// Why `connected` may read 0/0: the follower's snapshot state (ready: a snapshot was
    /// published; P height; validators known at it; up peers of any kind).
    pub fn conn_state(&self) -> String {
        let m = self.shared.metrics.lock().unwrap().clone();
        // inbound AppGossip / AppRequest frames since the start, all chains (logging only: a
        // non-validator should get none, avalanchego v1.15.3 gossip pushes to validators only)
        let ops = self.shared.net.lock().unwrap().clone().map(|n| n.stats().ops_in).unwrap_or_default();
        let op = |k: u32| ops.iter().find(|x| x.0 == k).map_or(0, |x| x.1);
        format!(
            "fol_ready {} p_height {} p_validators {} peers_up {} app_gossip_in {} app_request_in {}",
            m.ready as u8,
            m.p_height,
            m.validators,
            m.peers_up_validators + m.peers_up_other,
            op(avanet::proto::F_APP_GOSSIP),
            op(avanet::proto::F_APP_REQUEST)
        )
    }
}

/// Starts the follower thread on avanet; returns the layers' feed and the tx
/// sender. The network comes from `o.chain`; mainnet is refused here (see
/// [`start_with`]).
pub fn start(o: follower::Opts) -> Result<(FollowerFeed, TxOut, Arc<Shared>)> {
    start_with(o, false)
}

/// [`start`]; `allow_mainnet` must be true on purpose when `o.chain` is the
/// mainnet C-Chain (avanet refuses network ID 1 otherwise).
pub fn start_with(o: follower::Opts, allow_mainnet: bool) -> Result<(FollowerFeed, TxOut, Arc<Shared>)> {
    start_network(o, allow_mainnet, None)
}

pub fn start_observed(o: follower::Opts, allow_mainnet: bool, observer: Arc<dyn Observer>) -> Result<(FollowerFeed, TxOut, Arc<Shared>)> {
    start_network(o, allow_mainnet, Some(observer))
}

fn start_network(o: follower::Opts, allow_mainnet: bool, observer: Option<Arc<dyn Observer>>) -> Result<(FollowerFeed, TxOut, Arc<Shared>)> {
    std::fs::create_dir_all(&o.dir)?;
    let network = network::Network::of_chain(&o.chain).ok_or_else(|| anyhow!("unknown C-Chain ID {}", o.chain))?;
    let mut cfg = network.avanet_config(o.dir.join("keys"), o.dir.join("peers.cache"), allow_mainnet);
    cfg.log = o.net_log;
    let (net, rx) = avanet::Net::start(cfg)?;
    let net = Arc::new(net);
    start_wire(o, net.clone(), rx, observer).inspect_err(|_| net.stop())
}

/// Starts the follower thread on any [`wire::Wire`] (tests: a script).
pub fn start_on(o: follower::Opts, net: Arc<dyn wire::Wire>, nrx: Receiver<avanet::Event>) -> Result<(FollowerFeed, TxOut, Arc<Shared>)> {
    start_wire(o, net, nrx, None)
}

fn start_wire(o: follower::Opts, net: Arc<dyn wire::Wire>, nrx: Receiver<avanet::Event>, observer: Option<Arc<dyn Observer>>) -> Result<(FollowerFeed, TxOut, Arc<Shared>)> {
    let (otx, orx) = channel();
    let (vtx, vrx) = channel();
    let (ctx, crx) = channel();
    let shared = Arc::new(Shared { observer, ..Shared::default() });
    *shared.cmd.lock().unwrap() = Some(ctx.clone());
    let chain = o.chain;
    let mut f = follower::Follower::new(o, net, nrx, otx.clone(), vrx, crx, shared.clone())?;
    let owned = shared.clone();
    let thread = std::thread::Builder::new()
        .name("follower".into())
        .spawn(move || {
            let result = f.run();
            if let Err(e) = &result {
                let _ = otx.send(BEv::Fatal(format!("follower: {e:#}")));
            }
            owned.stop();
            result
        })
        .map_err(|e| anyhow!("follower thread: {e}"))?;
    Ok((FollowerFeed { shared: shared.clone(), thread: Some(thread), rx: orx, cmd: ctx, vtx }, TxOut { shared: shared.clone(), chain }, shared))
}
