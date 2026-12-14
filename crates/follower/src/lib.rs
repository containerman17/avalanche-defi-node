//! The native follower: the DeFi node as one Rust process without the Go
//! buddy. P-Chain from `pchain` (beacon rule, see `pfollow`), C-Chain blocks
//! through `avanet` and the `snowman` engine run as a stock non-validator,
//! handed to `node::layers` through [`FollowerFeed`].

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

/// How many heights past the tip [`Shared::heights`] names (the most `send_txs` can fan out).
pub const HEIGHTS: u64 = 6;

use alloy_primitives::B256;
use anyhow::{anyhow, Result};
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
    pub net: Mutex<Option<Arc<dyn wire::Wire>>>,
    /// the follower's counters (refreshed about every second)
    pub stats: Mutex<follower::Counters>,
    /// (tip height, rule R targets: slot-0 proposers of tip+1..tip+3)
    pub targets: Mutex<(u64, Vec<NodeId>)>,
    /// (tip height, the slot-0 proposer of tip+1, tip+2, ... tip+HEIGHTS, one per height,
    /// repeats kept): the fan-out of [`TxOut::send_txs`]
    pub heights: Mutex<(u64, Vec<NodeId>)>,
    /// the local API's view (P snapshot, new tips for `/v0/heads`)
    pub local: Arc<localapi::Local>,
    /// the follower thread's command queue (set by `start_on`)
    pub cmd: Mutex<Option<Sender<Cmd>>>,
    /// the puller and pusher thread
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
    rx: Receiver<BEv>,
    cmd: Sender<Cmd>,
    vtx: Sender<(B256, std::result::Result<(), String>)>,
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

/// Default `fault_share` of [`TxOut::send_txs_rule`]. Mainnet sits at about 98.0% connected stake
/// (2026-12: about 20 of 605 validators never accept a connection), so 98% would put a healthy
/// node in emergency most of the time.
pub const FAULT_SHARE: f64 = 0.95;

/// Sends txs through the follower's connections (rule R).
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
    pub fn send_tx(&self, raw: &[u8]) -> Result<Sent> {
        let entry = txout::gossip_entry(raw).ok_or_else(|| anyhow!("bytes do not decode as an Ethereum transaction"))?;
        let (tip, targets) = self.shared.targets.lock().unwrap().clone();
        if targets.is_empty() {
            return Err(anyhow!("no proposer targets yet"));
        }
        let net = self.shared.net.lock().unwrap().clone().ok_or_else(|| anyhow!("network not started"))?;
        let app = txout::app_bytes(&[entry]);
        let writes = net.app_gossip(&targets, self.chain, &app);
        Ok(Sent { hash: txout::tx_hash(raw), tip, writes })
    }

    /// Several txs in ONE PushGossip, in the given order (the receiver adds them in message
    /// order), to the slot-0 proposers of tip+1..tip+k (distinct nodes). `Sent::hash` is the
    /// last tx's hash.
    pub fn send_txs(&self, raws: &[&[u8]], k: usize) -> Result<Sent> {
        let mut entries = Vec::with_capacity(raws.len());
        for r in raws {
            entries.push(txout::gossip_entry(r).ok_or_else(|| anyhow!("bytes do not decode as an Ethereum transaction"))?);
        }
        let last = raws.last().ok_or_else(|| anyhow!("no tx"))?;
        let (tip, hs) = self.shared.heights.lock().unwrap().clone();
        let mut targets: Vec<NodeId> = Vec::new();
        for n in hs.into_iter().take(k) {
            if !targets.contains(&n) {
                targets.push(n);
            }
        }
        if targets.is_empty() {
            return Err(anyhow!("no proposer targets yet"));
        }
        let net = self.shared.net.lock().unwrap().clone().ok_or_else(|| anyhow!("network not started"))?;
        let writes = net.app_gossip(&targets, self.chain, &txout::app_bytes(&entries));
        Ok(Sent { hash: txout::tx_hash(last), tip, writes })
    }

    /// [`Self::send_txs`] to every validator we have an up connection to: the slot-0
    /// proposers of tip+1..tip+k first (same order as send_txs), then the other validators.
    /// The validator list is the last `/metrics` swap (about a second old). Writes are
    /// serial on this thread and never wait on a full socket (see `avanet::Net::app_gossip`).
    pub fn send_txs_all(&self, raws: &[&[u8]], k: usize) -> Result<Sent> {
        let mut entries = Vec::with_capacity(raws.len());
        for r in raws {
            entries.push(txout::gossip_entry(r).ok_or_else(|| anyhow!("bytes do not decode as an Ethereum transaction"))?);
        }
        let last = raws.last().ok_or_else(|| anyhow!("no tx"))?;
        let (tip, hs) = self.shared.heights.lock().unwrap().clone();
        let m = self.shared.metrics.lock().unwrap().clone();
        let mut targets: Vec<NodeId> = Vec::with_capacity(m.validators_up.len() + k);
        for n in hs.into_iter().take(k) {
            if !targets.contains(&n) {
                targets.push(n);
            }
        }
        // validators_up has no repeats: only the few proposers above need skipping
        let lead = targets.len();
        for n in &m.validators_up {
            if !targets[..lead].contains(n) {
                targets.push(*n);
            }
        }
        if m.validators_up.is_empty() {
            return Err(anyhow!("no validator peer up"));
        }
        let net = self.shared.net.lock().unwrap().clone().ok_or_else(|| anyhow!("network not started"))?;
        let writes = net.app_gossip(&targets, self.chain, &txout::app_bytes(&entries));
        Ok(Sent { hash: txout::tx_hash(last), tip, writes })
    }

    /// The send rule: [`Self::send_txs`] to the next proposers; while the connected stake share
    /// is under `fault_share` (an emergency: the node lost peers), [`Self::send_txs_all`].
    /// Returns whether it went to all. No RPC fallback: a stock node's RPC sees the same peers.
    pub fn send_txs_rule(&self, raws: &[&[u8]], k: usize, fault_share: f64) -> Result<(Sent, bool)> {
        let all = self.connected().0 < fault_share;
        let s = if all { self.send_txs_all(raws, k)? } else { self.send_txs(raws, k)? };
        Ok((s, all))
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

    /// Hands the tx to the scheduler's pusher: it goes out so that it arrives
    /// `lead_ns` before the next build at the proposer(s) that can build it
    /// (TXPUSH lines). Returns the tx hash and the pusher's tx ID.
    pub fn send_tx_lead(&self, raw: &[u8], lead_ns: u64) -> Result<([u8; 32], u64)> {
        let entry = txout::gossip_entry(raw).ok_or_else(|| anyhow!("bytes do not decode as an Ethereum transaction"))?;
        let pacer = self.shared.pacer.lock().unwrap().clone().ok_or_else(|| anyhow!("pusher not started"))?;
        let hash = txout::tx_hash(raw);
        let id = pacer.submit_tx(hash, txout::app_bytes(&[entry]), lead_ns);
        Ok((hash, id))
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
    std::fs::create_dir_all(&o.dir)?;
    let network = network::Network::of_chain(&o.chain).ok_or_else(|| anyhow!("unknown C-Chain ID {}", o.chain))?;
    let mut cfg = network.avanet_config(o.dir.join("keys"), o.dir.join("peers.cache"), allow_mainnet);
    cfg.log = o.net_log;
    let (net, rx) = avanet::Net::start(cfg)?;
    start_on(o, Arc::new(net), rx)
}

/// Starts the follower thread on any [`wire::Wire`] (tests: a script).
pub fn start_on(o: follower::Opts, net: Arc<dyn wire::Wire>, nrx: Receiver<avanet::Event>) -> Result<(FollowerFeed, TxOut, Arc<Shared>)> {
    let (otx, orx) = channel();
    let (vtx, vrx) = channel();
    let (ctx, crx) = channel();
    let shared = Arc::new(Shared::default());
    *shared.cmd.lock().unwrap() = Some(ctx.clone());
    let chain = o.chain;
    let mut f = follower::Follower::new(o, net, nrx, otx.clone(), vrx, crx, shared.clone())?;
    std::thread::Builder::new()
        .name("follower".into())
        .spawn(move || {
            if let Err(e) = f.run() {
                let _ = otx.send(BEv::Fatal(format!("follower: {e:#}")));
            }
        })
        .map_err(|e| anyhow!("follower thread: {e}"))?;
    Ok((FollowerFeed { rx: orx, cmd: ctx, vtx }, TxOut { shared: shared.clone(), chain }, shared))
}
