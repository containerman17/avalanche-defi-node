//! The connection manager: one I/O thread on epoll (mio) reads every
//! socket, and the caller's thread writes straight to the socket on the
//! send path (no queue hop).

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mio::net::TcpStream;
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use rustls::pki_types::ServerName;

use crate::bloom;
use crate::ids::{ChainId, Id, NodeId};
use crate::keys::Identity;
use crate::proto::{self, In, Out};

/// Library settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// 5 = Fuji, 1 = mainnet (1 needs [`Config::allow_mainnet`])
    pub network_id: u32,
    /// must be set to true on purpose for network ID 1; [`Net::start`]
    /// refuses mainnet otherwise (no constructor sets it)
    pub allow_mainnet: bool,
    /// directory of `avanet.key` (made at first start)
    pub key_dir: PathBuf,
    /// peer cache file (node ID, last address, signed-address time stamp)
    pub peer_cache: PathBuf,
    /// bootstrap peers, always held
    pub bootstrap: Vec<(NodeId, SocketAddr)>,
    /// also dial every peer address learned from peer lists (validators only
    /// are gossiped), not only the [`Net::want_peers`] set
    pub connect_all: bool,
    /// hard cap on connections
    pub max_peers: usize,
    /// deliver [`Event::AppGossip`] (transaction gossip etc.)
    pub app_gossip_events: bool,
    /// client version claimed in the Handshake (`version/constants.go` Current)
    pub client_version: (u32, u32, u32),
    /// upgrade time claimed in the Handshake (unix s, `upgrade.Config.LatestTime`)
    pub upgrade_time: u64,
    /// print connection log lines to stderr
    pub log: bool,
}

impl Config {
    /// Fuji defaults for avalanchego v1.15.3.
    pub fn fuji(key_dir: PathBuf, peer_cache: PathBuf) -> Config {
        Config {
            network_id: 5,
            allow_mainnet: false,
            key_dir,
            peer_cache,
            bootstrap: fuji_bootstrappers(),
            connect_all: false,
            max_peers: 2000,
            app_gossip_events: false,
            client_version: (1, 15, 3),
            // IglooTime is unscheduled in v1.15.3: 9999-12-01 00:00 UTC
            upgrade_time: 253_399_622_400,
            log: false,
        }
    }
}

impl Config {
    /// Mainnet defaults for avalanchego v1.15.3. `allow_mainnet` stays
    /// false: the caller sets it on purpose, or [`Net::start`] refuses.
    pub fn mainnet(key_dir: PathBuf, peer_cache: PathBuf) -> Config {
        Config { network_id: 1, bootstrap: mainnet_bootstrappers(), ..Config::fuji(key_dir, peer_cache) }
    }
}

/// Mainnet bootstrap nodes (`genesis/bootstrappers.json`, v1.15.3).
pub fn mainnet_bootstrappers() -> Vec<(NodeId, SocketAddr)> {
    const L: &[(&str, &str)] = &[
        ("NodeID-A6onFGyJjA37EZ7kYHANMR1PFRT8NmXrF", "54.232.137.108:9651"),
        ("NodeID-6SwnPJLH8cWfrJ162JjZekbmzaFpjPcf", "13.124.187.98:9651"),
        ("NodeID-GSgaA47umS1px2ohVjodW9621Ks63xDxD", "54.232.142.167:9651"),
        ("NodeID-BQEo5Fy1FRKLbX51ejqDd14cuSXJKArH2", "3.39.67.183:9651"),
        ("NodeID-Drv1Qh7iJvW3zGBBeRnYfCzk56VCRM2GQ", "13.245.185.253:9651"),
        ("NodeID-DAtCoXfLT6Y83dgJ7FmQg8eR53hz37J79", "13.246.169.11:9651"),
        ("NodeID-FGRoKnyYKFWYFMb6Xbocf4hKuyCBENgWM", "13.251.82.39:9651"),
        ("NodeID-Dw7tuwxpAmcpvVGp9JzaHAR3REPoJ8f2R", "34.250.50.224:9651"),
        ("NodeID-4kCLS16Wy73nt1Zm54jFZsL7Msrv3UCeJ", "18.142.247.237:9651"),
        ("NodeID-9T7NXBFpp8LWCyc58YdKNoowDipdVKAWz", "34.252.106.116:9651"),
        ("NodeID-6ghBh6yof5ouMCya2n9fHzhpWouiZFVVj", "43.205.156.229:9651"),
        ("NodeID-HiFv1DpKXkAAfJ1NHWVqQoojjznibZXHP", "13.233.176.118:9651"),
        ("NodeID-Fv3t2shrpkmvLnvNzcv1rqRKbDAYFnUor", "35.164.160.193:9651"),
        ("NodeID-AaxT2P4uuPAHb7vAD8mNvjQ3jgyaV7tu9", "54.185.77.104:9651"),
        ("NodeID-kZNuQMHhydefgnwjYX1fhHMpRNAs9my1", "3.74.3.14:9651"),
        ("NodeID-A7GwTSd47AcDVqpTVj7YtxtjHREM33EJw", "3.135.107.20:9651"),
        ("NodeID-Hr78Fy8uDYiRYocRYHXp4eLCYeb8x5UuM", "3.77.28.168:9651"),
        ("NodeID-9CkG9MBNavnw7EVSRsuFr7ws9gascDQy3", "18.216.88.69:9651"),
        ("NodeID-A8jypu63CWp76STwKdqP6e9hjL675kdiG", "3.24.26.175:9651"),
        ("NodeID-HsBEx3L71EHWSXaE6gvk2VsNntFEZsxqc", "52.64.55.185:9651"),
        ("NodeID-Nr584bLpGgbCUbZFSBaBz3Xum5wpca9Ym", "16.162.27.145:9651"),
        ("NodeID-QKGoUvqcgormCoMj6yPw9isY7DX9H4mdd", "18.163.169.191:9651"),
        ("NodeID-HCw7S2TVbFPDWNBo1GnFWqJ47f9rDJtt1", "13.39.184.151:9651"),
        ("NodeID-FYv1Lb29SqMpywYXH7yNkcFAzRF2jvm3K", "13.36.28.133:9651"),
    ];
    L.iter().map(|(n, a)| (NodeId::parse(n).unwrap(), a.parse().unwrap())).collect()
}

/// Fuji bootstrap nodes (`genesis/bootstrappers.json`, v1.15.3).
pub fn fuji_bootstrappers() -> Vec<(NodeId, SocketAddr)> {
    const L: &[(&str, &str)] = &[
        ("NodeID-2m38qc95mhHXtrhjyGbe7r2NhniqHHJRB", "18.192.93.241:9651"),
        ("NodeID-JjvzhxnLHLUQ5HjVRkvG827ivbLXPwA9u", "3.76.143.200:9651"),
        ("NodeID-LegbVf6qaMKcsXPnLStkdc1JVktmmiDxy", "16.163.84.252:9651"),
        ("NodeID-HGZ8ae74J3odT8ESreAdCtdnvWG1J4X5n", "13.237.111.196:9651"),
        ("NodeID-CYKruAjwH1BmV3m37sXNuprbr7dGQuJwG", "18.167.242.179:9651"),
        ("NodeID-4KXitMCoE9p2BHA6VzXtaTxLoEjNDo2Pt", "54.207.25.7:9651"),
        ("NodeID-LQwRLm4cbJ7T2kxcxp4uXCU5XD8DFrE1C", "18.230.200.134:9651"),
        ("NodeID-4CWTbdvgXHY1CLXqQNAp22nJDo5nAmts6", "13.55.124.229:9651"),
        ("NodeID-4QBwET5o8kUhvt9xArhir4d3R25CtmZho", "3.99.55.15:9651"),
        ("NodeID-JyE4P8f4cTryNV8DCz2M81bMtGhFFHexG", "18.228.229.17:9651"),
        ("NodeID-EDESh4DfZFC15i613pMtWniQ9arbBZRnL", "52.29.72.46:9651"),
        ("NodeID-BFa1padLXBj7VHa2JYvYGzcTBPQGjPhUy", "16.163.75.62:9651"),
        ("NodeID-CZmZ9xpCzkWqjAyS7L4htzh5Lg6kf1k18", "34.248.69.195:9651"),
        ("NodeID-FesGqwKq7z5nPFHa5iwZctHE5EZV9Lpdq", "54.66.120.144:9651"),
        ("NodeID-84KbQHSDnojroCVY7vQ7u9Tx7pUonPaS", "3.97.132.61:9651"),
        ("NodeID-CTtkcXvVdhpNp6f97LEUXPwsRD3A2ZHqP", "18.230.111.83:9651"),
        ("NodeID-hArafGhY2HFTbwaaVh1CSCUCUCiJ2Vfb", "52.67.156.131:9651"),
        ("NodeID-4B4rc5vdD1758JSBYL1xyvE5NHGzz6xzH", "176.34.80.199:9651"),
        ("NodeID-EzGaipqomyK9UKx9DBHV6Ky3y68hoknrF", "176.34.97.64:9651"),
        ("NodeID-NpagUxt6KQiwPch9Sd4osv8kD1TZnkjdk", "3.97.255.92:9651"),
        ("NodeID-3VWnZNViBP2b56QBY7pNJSLzN2rkTyqnK", "54.20.25.221:9651"),
    ];
    L.iter().map(|(n, a)| (NodeId::parse(n).unwrap(), a.parse().unwrap())).collect()
}

/// What the library tells the caller.
#[derive(Debug)]
pub enum Event {
    /// handshake done both ways; sends to this peer now work
    Up(NodeId),
    /// connection closed, with the reason
    Down(NodeId, String),
    /// answer to [`Net::pull_query`]
    Chits { from: NodeId, chain: ChainId, req_id: u32, preferred: Id, preferred_at_height: Id, accepted: Id, accepted_height: u64, recv_ns: u64, rtt_ns: u64 },
    /// answer to [`Net::get`]
    Put { from: NodeId, chain: ChainId, req_id: u32, block: Vec<u8>, recv_ns: u64, rtt_ns: u64 },
    /// answer to [`Net::get_ancestors`]: the block asked for first, then its parents
    Ancestors { from: NodeId, chain: ChainId, req_id: u32, blocks: Vec<Vec<u8>>, recv_ns: u64, rtt_ns: u64 },
    /// (`rtt_ns` on Chits, Put and Ancestors: from the request write to the
    /// read of its answer, ns)
    /// no answer before the deadline, or the peer went down; avalanchego
    /// has no failure message on the wire for these requests
    Failed { from: NodeId, chain: ChainId, req_id: u32 },
    /// answer to [`Net::get_accepted_frontier`]
    AcceptedFrontier { from: NodeId, chain: ChainId, req_id: u32, container_id: Id, recv_ns: u64, rtt_ns: u64 },
    /// answer to [`Net::get_accepted`]
    Accepted { from: NodeId, chain: ChainId, req_id: u32, container_ids: Vec<Id>, recv_ns: u64, rtt_ns: u64 },
    /// a block we did not ask for: a PushQuery, or a Put with no request
    /// (validators send these only to validators, so a non-validator should
    /// never see one; surfaced so nothing is lost)
    Pushed { from: NodeId, chain: ChainId, block: Vec<u8>, recv_ns: u64 },
    /// AppGossip (only with [`Config::app_gossip_events`])
    AppGossip { from: NodeId, chain: ChainId, bytes: Vec<u8>, recv_ns: u64 },
    /// a peer asks for one container; answer with [`Net::put`] (same
    /// `req_id`) if we have it, or not at all (avalanchego sends nothing then)
    Get { from: NodeId, chain: ChainId, req_id: u32, container_id: Id, deadline_ns: u64, recv_ns: u64 },
}

/// Counters for tests and monitoring.
#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub up: usize,
    pub connecting: usize,
    pub known_addrs: usize,
    pub dials: u64,
    pub dial_fail: u64,
    pub handshakes: u64,
    pub frames_in: u64,
    pub bytes_in: u64,
    pub zstd_in: u64,
    pub late_answers: u64,
    pub send_blocked: u64,
    pub parse_errors: u64,
    /// closed connections by state and reason, e.g. "Up: eof (peer closed)"
    pub close_reasons: Vec<(String, u64)>,
    /// inbound frames by p2p.Message field number
    pub ops_in: Vec<(u32, u64)>,
}

#[inline]
pub fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

const WAKER: Token = Token(0);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// whole TLS + p2p handshake (peer side: `ReadHandshakeTimeout` 15 s for TLS)
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// peers ping every 22.5 s (`DefaultPingFrequency`); 60 s silence = dead
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// We ping each up peer this often, as a Go node does (peer.go:606 and
/// 635-662, `DefaultPingFrequency` = 3/4 of `DefaultPingPongTimeout`,
/// utils/constants/networking.go:18-19). A Go peer's read deadline is
/// `PongTimeout` = 30 s after the last frame it read (peer.go:356,
/// `nextTimeout` peer.go:1197-1198), so we do not rely on its pings alone.
/// (Mainnet 2026-11-30: one operator's validators on 6 IPs still close
/// non-validators after 20 to 50 s, the stock Go node too; pings do not change that.)
pub const PING_FREQUENCY: Duration = Duration::from_millis(22_500);
/// Redial delays as the Go node (v1.15.3): `DefaultNetworkInitialReconnectDelay`
/// 1 s and `DefaultNetworkMaxReconnectDelay` 1 min (utils/constants/networking.go:104-105).
const INITIAL_RECONNECT_DELAY: Duration = Duration::from_secs(1);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(60);

/// `trackedIP.increaseDelay` (network/tracked_ip.go:46-64): a zero delay starts at
/// `initial`, then the delay is multiplied by [1, 2); above `max` it becomes
/// [0.75, 1) * max. `r1`, `r2` are uniform in [0, 1) (Go: math/rand Float64).
pub fn increase_delay(delay: Duration, initial: Duration, max: Duration, r1: f64, r2: f64) -> Duration {
    let d = if delay.is_zero() { initial } else { delay };
    let d = d.mul_f64(1.0 + r1);
    if d > max {
        max.mul_f64((3.0 + r2) / 4.0)
    } else {
        d
    }
}

/// [`increase_delay`] with the Go defaults.
pub fn next_redial_delay(delay: Duration, r1: f64, r2: f64) -> Duration {
    increase_delay(delay, INITIAL_RECONNECT_DELAY, MAX_RECONNECT_DELAY, r1, r2)
}
const DIALS_PER_TICK: usize = 2; // 10 ms tick: at most 200 dial starts/s, far under the 256/s accept limit of one peer
const MAX_IN_FLIGHT_DIALS: usize = 64;
const PEERLIST_PULL: Duration = Duration::from_secs(2); // `DefaultNetworkPeerListPullGossipFreq`
const CACHE_SAVE: Duration = Duration::from_secs(60);
const MAX_PENDING_TLS: usize = 8 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Pull,
    Get,
    Anc,
    Frontier,
    Accepted,
}

struct Pending {
    kind: Kind,
    chain: ChainId,
    deadline: Instant,
    /// CLOCK_REALTIME ns when the request was written
    sent_ns: u64,
}

/// The kernel's smoothed round trip of one connection (TCP_INFO).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtt {
    /// tcpi_rtt, µs
    pub srtt_us: u32,
    /// tcpi_rttvar, µs
    pub rttvar_us: u32,
}

/// Socket and TLS state, shared by the I/O thread and senders.
struct Io {
    tls: rustls::ClientConnection,
    sock: TcpStream,
    writable_armed: bool,
    dead: Option<String>,
    /// the last frames written (time, bytes), for the close log
    tx: std::collections::VecDeque<(Instant, usize)>,
}

fn note_tx(io: &mut Io, n: usize) {
    if io.tx.len() == 4 {
        io.tx.pop_front();
    }
    io.tx.push_back((Instant::now(), n));
}

struct Conn {
    node: NodeId,
    token: Token,
    io: Mutex<Io>,
    up: AtomicBool,
}

#[derive(Clone, Copy)]
struct AddrInfo {
    addr: SocketAddr,
    ts: u64,
}

#[derive(Default)]
struct Shared {
    want: HashSet<NodeId>,
    want_dirty: bool,
}

struct Inner {
    cfg: Config,
    registry: Registry,
    waker: Waker,
    conns: RwLock<HashMap<NodeId, Arc<Conn>>>,
    pending: Mutex<HashMap<(NodeId, u32), Pending>>,
    shared: Mutex<Shared>,
    dead: Mutex<Vec<NodeId>>,
    addrs: RwLock<HashMap<NodeId, AddrInfo>>,
    stop: AtomicBool,
    st: StatsAtomic,
    reasons: Mutex<HashMap<String, u64>>,
}

struct StatsAtomic {
    dials: AtomicU64,
    dial_fail: AtomicU64,
    handshakes: AtomicU64,
    frames_in: AtomicU64,
    bytes_in: AtomicU64,
    zstd_in: AtomicU64,
    late: AtomicU64,
    send_blocked: AtomicU64,
    parse_errors: AtomicU64,
    ops: [AtomicU64; 40],
    up: AtomicU64,
    connecting: AtomicU64,
}

impl Default for StatsAtomic {
    fn default() -> Self {
        StatsAtomic {
            dials: AtomicU64::new(0),
            dial_fail: AtomicU64::new(0),
            handshakes: AtomicU64::new(0),
            frames_in: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            zstd_in: AtomicU64::new(0),
            late: AtomicU64::new(0),
            send_blocked: AtomicU64::new(0),
            parse_errors: AtomicU64::new(0),
            ops: std::array::from_fn(|_| AtomicU64::new(0)),
            up: AtomicU64::new(0),
            connecting: AtomicU64::new(0),
        }
    }
}

/// Handle to the running transport. Cheap to clone; all methods take `&self`
/// and can be called from any thread.
#[derive(Clone)]
pub struct Net {
    inner: Arc<Inner>,
    pub node_id: NodeId,
}

thread_local! {
    static FRAME: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(Vec::with_capacity(4096));
}

macro_rules! log {
    ($cfg:expr, $($t:tt)*) => { if $cfg.log { eprintln!("avanet {}", format_args!($($t)*)); } };
}

impl Net {
    /// Start the I/O thread. Loads or makes the identity in `key_dir`.
    pub fn start(cfg: Config) -> io::Result<(Net, Receiver<Event>)> {
        if cfg.network_id == 1 && !cfg.allow_mainnet {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "mainnet needs Config::allow_mainnet = true"));
        }
        let id = Identity::load_or_create(&cfg.key_dir)?;
        let poll = Poll::new()?;
        let registry = poll.registry().try_clone()?;
        let waker = Waker::new(poll.registry(), WAKER)?;
        let mut addrs = HashMap::new();
        for (n, a, ts) in load_cache(&cfg.peer_cache) {
            addrs.insert(n, AddrInfo { addr: a, ts });
        }
        let inner = Arc::new(Inner {
            cfg: cfg.clone(),
            registry,
            waker,
            conns: RwLock::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            shared: Mutex::new(Shared::default()),
            dead: Mutex::new(Vec::new()),
            addrs: RwLock::new(addrs),
            stop: AtomicBool::new(false),
            st: StatsAtomic::default(),
            reasons: Mutex::new(HashMap::new()),
        });
        let (tx, rx) = channel();
        let node_id = id.node_id;
        let tls_cfg = crate::tls::client_config(&id);
        let mut lp = Loop::new(inner.clone(), id, tls_cfg, tx);
        std::thread::Builder::new().name("avanet-io".into()).spawn(move || lp.run(poll))?;
        Ok((Net { inner, node_id }, rx))
    }

    /// Stop the I/O thread (connections close; the peer cache is saved).
    pub fn stop(&self) {
        self.inner.stop.store(true, Relaxed);
        let _ = self.inner.waker.wake();
    }

    /// The set of peers to hold connections to. The library dials, keeps and
    /// redials them; peers not in the set (and not bootstrap) are closed
    /// unless [`Config::connect_all`].
    pub fn want_peers(&self, ids: &[NodeId]) {
        let mut s = self.inner.shared.lock().unwrap();
        s.want = ids.iter().copied().collect();
        s.want_dirty = true;
        drop(s);
        let _ = self.inner.waker.wake();
    }

    pub fn is_up(&self, peer: &NodeId) -> bool {
        self.inner.conns.read().unwrap().get(peer).is_some_and(|c| c.up.load(Relaxed))
    }

    pub fn up_peers(&self) -> Vec<NodeId> {
        self.inner.conns.read().unwrap().values().filter(|c| c.up.load(Relaxed)).map(|c| c.node).collect()
    }

    /// Addresses learned (peer lists, cache, bootstrap).
    pub fn known_peers(&self) -> Vec<(NodeId, SocketAddr, u64)> {
        self.inner.addrs.read().unwrap().iter().map(|(n, a)| (*n, a.addr, a.ts)).collect()
    }

    pub fn stats(&self) -> Stats {
        let s = &self.inner.st;
        Stats {
            up: s.up.load(Relaxed) as usize,
            connecting: s.connecting.load(Relaxed) as usize,
            known_addrs: self.inner.addrs.read().unwrap().len(),
            dials: s.dials.load(Relaxed),
            dial_fail: s.dial_fail.load(Relaxed),
            handshakes: s.handshakes.load(Relaxed),
            frames_in: s.frames_in.load(Relaxed),
            bytes_in: s.bytes_in.load(Relaxed),
            zstd_in: s.zstd_in.load(Relaxed),
            late_answers: s.late.load(Relaxed),
            send_blocked: s.send_blocked.load(Relaxed),
            parse_errors: s.parse_errors.load(Relaxed),
            close_reasons: {
                let mut v: Vec<_> = self.inner.reasons.lock().unwrap().iter().map(|(k, v)| (k.clone(), *v)).collect();
                v.sort_by(|a, b| b.1.cmp(&a.1));
                v
            },
            ops_in: s.ops.iter().enumerate().filter_map(|(i, c)| {
                let v = c.load(Relaxed);
                (v > 0).then_some((i as u32, v))
            }).collect(),
        }
    }

    /// Ask `peer` for its preference (answer: [`Event::Chits`]).
    pub fn pull_query(&self, peer: NodeId, chain: ChainId, req_id: u32, deadline: Duration, block_id: Id, requested_height: u64) -> u64 {
        let m = Out::PullQuery { chain: &chain, req: req_id, deadline_ns: deadline.as_nanos() as u64, block: &block_id, height: requested_height };
        self.request(peer, chain, req_id, deadline, Kind::Pull, &m)
    }

    /// Ask `peer` for one block (answer: [`Event::Put`]).
    pub fn get(&self, peer: NodeId, chain: ChainId, req_id: u32, deadline: Duration, block_id: Id) -> u64 {
        let m = Out::Get { chain: &chain, req: req_id, deadline_ns: deadline.as_nanos() as u64, block: &block_id };
        self.request(peer, chain, req_id, deadline, Kind::Get, &m)
    }

    /// Ask `peer` for a block and its ancestors (answer: [`Event::Ancestors`];
    /// the peer decides how many, avalanchego sends up to 2,000 blocks, 1.6 MiB).
    pub fn get_ancestors(&self, peer: NodeId, chain: ChainId, req_id: u32, deadline: Duration, block_id: Id) -> u64 {
        let m = Out::GetAncestors { chain: &chain, req: req_id, deadline_ns: deadline.as_nanos() as u64, block: &block_id };
        self.request(peer, chain, req_id, deadline, Kind::Anc, &m)
    }

    /// Ask `peer` for its last accepted block (answer: [`Event::AcceptedFrontier`]).
    pub fn get_accepted_frontier(&self, peer: NodeId, chain: ChainId, req_id: u32, deadline: Duration) -> u64 {
        let m = Out::GetAcceptedFrontier { chain: &chain, req: req_id, deadline_ns: deadline.as_nanos() as u64 };
        self.request(peer, chain, req_id, deadline, Kind::Frontier, &m)
    }

    /// Ask `peer` which of `ids` it has accepted (answer: [`Event::Accepted`]).
    pub fn get_accepted(&self, peer: NodeId, chain: ChainId, req_id: u32, deadline: Duration, ids: &[Id]) -> u64 {
        let m = Out::GetAccepted { chain: &chain, req: req_id, deadline_ns: deadline.as_nanos() as u64, ids };
        self.request(peer, chain, req_id, deadline, Kind::Accepted, &m)
    }

    /// Returns the write time (ns), or 0 if the peer is not up. A 0 return
    /// gives no Failed event.
    fn request(&self, peer: NodeId, chain: ChainId, req_id: u32, deadline: Duration, kind: Kind, m: &Out) -> u64 {
        let Some(c) = self.conn(&peer) else { return 0 };
        self.inner.pending.lock().unwrap().insert((peer, req_id), Pending { kind, chain, deadline: Instant::now() + deadline, sent_ns: now_ns() });
        let t = FRAME.with(|f| {
            let mut f = f.borrow_mut();
            f.clear();
            m.encode_frame(&mut f);
            self.write(&c, &f)
        });
        let mut p = self.inner.pending.lock().unwrap();
        if t == 0 {
            p.remove(&(peer, req_id));
        } else if let Some(x) = p.get_mut(&(peer, req_id)) {
            x.sent_ns = t;
        }
        t
    }

    /// The kernel's smoothed TCP round trip to `peer` (getsockopt TCP_INFO),
    /// None if the peer is not up.
    pub fn rtt(&self, peer: &NodeId) -> Option<Rtt> {
        use std::os::fd::AsRawFd;
        let c = self.conn(peer)?;
        let fd = c.io.lock().unwrap().sock.as_raw_fd();
        let mut ti: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        let r = unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_INFO, &mut ti as *mut _ as *mut libc::c_void, &mut len) };
        (r == 0).then_some(Rtt { srtt_us: ti.tcpi_rtt, rttvar_us: ti.tcpi_rttvar })
    }

    /// Send AppGossip to each peer, writing to each socket from this thread.
    /// Returns per peer the CLOCK_REALTIME ns right after the write call
    /// returned (0 = not connected).
    pub fn app_gossip(&self, peers: &[NodeId], chain: ChainId, bytes: &[u8]) -> Vec<(NodeId, u64)> {
        FRAME.with(|f| {
            let mut f = f.borrow_mut();
            f.clear();
            Out::AppGossip { chain: &chain, bytes }.encode_frame(&mut f);
            let conns = self.inner.conns.read().unwrap();
            let list: Vec<(NodeId, Option<Arc<Conn>>)> = peers.iter().map(|p| (*p, conns.get(p).filter(|c| c.up.load(Relaxed)).cloned())).collect();
            drop(conns);
            list.into_iter().map(|(p, c)| (p, c.map_or(0, |c| self.write(&c, &f)))).collect()
        })
    }

    /// Check the turn after waiting for the peer writer. None means no attempt.
    /// Zero means an attempted write could have reached the peer only in part.
    pub fn gossip_if(&self, peer: NodeId, chain: ChainId, bytes: &[u8], ready: &dyn Fn() -> bool) -> Option<u64> {
        let c = self.conn(&peer)?;
        FRAME.with(|f| {
            let mut f = f.borrow_mut();
            f.clear();
            Out::AppGossip { chain: &chain, bytes }.encode_frame(&mut f);
            self.write_if(&c, &f, &|| c.up.load(Relaxed) && ready()).map(|(at, flushed)| if flushed { at } else { 0 })
        })
    }

    /// Answer a peer's [`Event::Get`] with the container. Returns the write
    /// time (ns), 0 if the peer is not up.
    pub fn put(&self, peer: NodeId, chain: ChainId, req_id: u32, container: &[u8]) -> u64 {
        let Some(c) = self.conn(&peer) else { return 0 };
        FRAME.with(|f| {
            let mut f = f.borrow_mut();
            f.clear();
            Out::Put { chain: &chain, req: req_id, container }.encode_frame(&mut f);
            self.write(&c, &f)
        })
    }

    fn conn(&self, peer: &NodeId) -> Option<Arc<Conn>> {
        self.inner.conns.read().unwrap().get(peer).filter(|c| c.up.load(Relaxed)).cloned()
    }

    /// Encrypt one frame and write it to the socket now.
    fn write(&self, c: &Conn, frame: &[u8]) -> u64 {
        self.write_if(c, frame, &|| true).map_or(0, |(at, _)| at)
    }

    fn write_if(&self, c: &Conn, frame: &[u8], ready: &dyn Fn() -> bool) -> Option<(u64, bool)> {
        let mut io = c.io.lock().unwrap();
        if io.dead.is_some() || !ready() {
            return None;
        }
        note_tx(&mut io, frame.len());
        if io.tls.writer().write_all(frame).is_err() {
            io.dead = Some("send buffer full".into());
            drop(io);
            self.mark_dead(c.node);
            return Some((0, false));
        }
        match flush(&mut io) {
            Ok(done) => {
                let t = now_ns();
                if !done {
                    self.inner.st.send_blocked.fetch_add(1, Relaxed);
                    arm_writable(&self.inner.registry, &mut io, c.token);
                }
                Some((t, done))
            }
            Err(e) => {
                io.dead = Some(format!("write: {e}"));
                drop(io);
                self.mark_dead(c.node);
                Some((0, false))
            }
        }
    }

    fn mark_dead(&self, n: NodeId) {
        self.inner.dead.lock().unwrap().push(n);
        let _ = self.inner.waker.wake();
    }
}

/// Write pending TLS records. Ok(true) = all written, Ok(false) = socket full.
fn flush(io: &mut Io) -> io::Result<bool> {
    while io.tls.wants_write() {
        match io.tls.write_tls(&mut io.sock) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write 0")),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn arm_writable(reg: &Registry, io: &mut Io, tok: Token) {
    if !io.writable_armed {
        io.writable_armed = true;
        let _ = reg.reregister(&mut io.sock, tok, Interest::READABLE | Interest::WRITABLE);
    }
}

fn load_cache(p: &PathBuf) -> Vec<(NodeId, SocketAddr, u64)> {
    let Ok(s) = std::fs::read_to_string(p) else { return vec![] };
    s.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((NodeId::parse(it.next()?)?, it.next()?.parse().ok()?, it.next()?.parse().ok()?))
        })
        .collect()
}

fn save_cache(p: &PathBuf, addrs: &HashMap<NodeId, AddrInfo>) {
    let mut s = String::with_capacity(addrs.len() * 80);
    let mut v: Vec<_> = addrs.iter().collect();
    v.sort_by_key(|(n, _)| **n);
    for (n, a) in v {
        s.push_str(&format!("{} {} {}\n", n, a.addr, a.ts));
    }
    let tmp = p.with_extension("tmp");
    if std::fs::write(&tmp, s).is_ok() {
        let _ = std::fs::rename(&tmp, p);
    }
}

fn routable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !(v.is_private() || v.is_loopback() || v.is_unspecified() || v.is_link_local() || v.is_broadcast() || v.is_multicast()),
        IpAddr::V6(v) => !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80),
    }
}

fn ip_from(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => {
            let v6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?);
            Some(v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)))
        }
        _ => None,
    }
}

// ---------- I/O thread ----------

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum State {
    TcpConnecting,
    Tls,
    /// TLS done, our Handshake sent; waiting for theirs, then their PeerList
    P2p,
    Up,
}

struct Local {
    conn: Arc<Conn>,
    state: State,
    started: Instant,
    last_rx: Instant,
    got_hs: bool,
    rbuf: Vec<u8>,
    addr: SocketAddr,
    /// the last frames read (time, op), for the close log
    rx: std::collections::VecDeque<(Instant, u32)>,
    /// when we ping this peer next (set when it comes up)
    next_ping: Instant,
}

struct DialState {
    next: Instant,
    /// the tracked IP's delay (Go `trackedIP.delay`; 0 = dial at once)
    delay: Duration,
}

struct Loop {
    inner: Arc<Inner>,
    id: Identity,
    tls_cfg: Arc<rustls::ClientConfig>,
    tx: Sender<Event>,
    slots: Vec<Option<Local>>,
    free: Vec<usize>,
    by_node: HashMap<NodeId, usize>,
    dial: HashMap<NodeId, DialState>,
    want: HashSet<NodeId>,
    boot: HashSet<NodeId>,
    signed_ip: (u64, Vec<u8>, [u8; 96]),
    bloom: (Vec<u8>, Vec<u8>),
    bloom_n: usize,
    next_pull: Instant,
    next_save: Instant,
    cache_dirty: bool,
    zdec: zstd::bulk::Decompressor<'static>,
    zbuf: Vec<u8>,
    tmp: Vec<u8>,
    rng: u64,
}

impl Loop {
    fn new(inner: Arc<Inner>, id: Identity, tls_cfg: Arc<rustls::ClientConfig>, tx: Sender<Event>) -> Loop {
        let ts = now_ns() / 1_000_000_000;
        let (_, tls_sig, bls_sig) = id.sign_ip(IpAddr::from([0u8, 0, 0, 0]), 1, ts);
        let boot: HashSet<NodeId> = inner.cfg.bootstrap.iter().map(|b| b.0).collect();
        {
            let mut a = inner.addrs.write().unwrap();
            for (n, addr) in &inner.cfg.bootstrap {
                a.entry(*n).or_insert(AddrInfo { addr: *addr, ts: 0 });
            }
        }
        let now = Instant::now();
        let mut l = Loop {
            inner,
            id,
            tls_cfg,
            tx,
            slots: vec![None], // slot 0 = waker
            free: vec![],
            by_node: HashMap::new(),
            dial: HashMap::new(),
            want: HashSet::new(),
            boot,
            signed_ip: (ts, tls_sig, bls_sig),
            bloom: (vec![], vec![]),
            bloom_n: usize::MAX,
            next_pull: now + PEERLIST_PULL,
            next_save: now + CACHE_SAVE,
            cache_dirty: false,
            zdec: zstd::bulk::Decompressor::new().expect("zstd"),
            zbuf: Vec::new(),
            tmp: vec![0u8; 64 * 1024],
            rng: now_ns() | 1,
        };
        l.rebuild_bloom();
        l
    }

    /// uniform in [0, 1)
    fn rand_f64(&mut self) -> f64 {
        (self.rand() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn rand(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    /// Known-peers filter over the signed addresses we hold, sized as the
    /// node does (`network/ip_tracker.go` resetBloom).
    fn rebuild_bloom(&mut self) {
        let addrs = self.inner.addrs.read().unwrap();
        let known: Vec<(NodeId, u64)> = addrs.iter().filter(|(_, a)| a.ts > 0).map(|(n, a)| (*n, a.ts)).collect();
        drop(addrs);
        if known.len() == self.bloom_n {
            return;
        }
        self.bloom_n = known.len();
        let mut f = bloom::Filter::for_count(2 * known.len());
        let salt: [u8; 32] = ring::rand::generate(&ring::rand::SystemRandom::new()).expect("rng").expose();
        for (n, ts) in known {
            f.add(bloom::hash(&bloom::gossip_id(&n.0, ts), &salt));
        }
        self.bloom = (f.marshal(), salt.to_vec());
    }

    fn desired(&self, n: &NodeId) -> bool {
        self.boot.contains(n) || self.want.contains(n) || self.inner.cfg.connect_all
    }

    fn run(&mut self, mut poll: Poll) {
        let mut events = Events::with_capacity(1024);
        let mut next_tick = Instant::now();
        loop {
            let now = Instant::now();
            let timeout = next_tick.saturating_duration_since(now);
            if let Err(e) = poll.poll(&mut events, Some(timeout)) {
                if e.kind() != io::ErrorKind::Interrupted {
                    log!(self.inner.cfg, "poll: {e}");
                }
            }
            if self.inner.stop.load(Relaxed) {
                for i in 0..self.slots.len() {
                    if self.slots[i].is_some() {
                        self.close(i, "stopped".into());
                    }
                }
                save_cache(&self.inner.cfg.peer_cache, &self.inner.addrs.read().unwrap());
                return;
            }
            for ev in events.iter() {
                let t = ev.token().0;
                if t == 0 {
                    continue;
                }
                if ev.is_writable() {
                    self.on_writable(t);
                }
                if ev.is_readable() || ev.is_read_closed() || ev.is_error() {
                    self.on_readable(t);
                }
            }
            let dead: Vec<NodeId> = std::mem::take(&mut *self.inner.dead.lock().unwrap());
            for n in dead {
                if let Some(&i) = self.by_node.get(&n) {
                    let r = self.slots[i].as_ref().and_then(|l| l.conn.io.lock().unwrap().dead.clone()).unwrap_or_else(|| "dead".into());
                    self.close(i, r);
                }
            }
            let now = Instant::now();
            if now >= next_tick {
                self.tick(now);
                next_tick = now + Duration::from_millis(10);
            }
        }
    }

    fn tick(&mut self, now: Instant) {
        // request deadlines
        {
            let mut p = self.inner.pending.lock().unwrap();
            if !p.is_empty() {
                let mut gone = vec![];
                p.retain(|(n, r), v| {
                    if v.deadline <= now {
                        gone.push((*n, *r, v.chain));
                        false
                    } else {
                        true
                    }
                });
                drop(p);
                for (from, req_id, chain) in gone {
                    let _ = self.tx.send(Event::Failed { from, chain, req_id });
                }
            }
        }
        // want set
        {
            let mut s = self.inner.shared.lock().unwrap();
            if s.want_dirty {
                s.want_dirty = false;
                self.want = s.want.clone();
                drop(s);
                if !self.inner.cfg.connect_all {
                    let drop_list: Vec<usize> = self.by_node.iter().filter(|(n, _)| !self.desired(n)).map(|(_, &i)| i).collect();
                    for i in drop_list {
                        self.close(i, "not wanted".into());
                    }
                }
            }
        }
        // timeouts
        for i in 1..self.slots.len() {
            let Some(l) = &self.slots[i] else { continue };
            let reason = match l.state {
                State::TcpConnecting if now - l.started > TCP_CONNECT_TIMEOUT => Some("tcp connect timeout"),
                State::Tls | State::P2p if now - l.started > HANDSHAKE_TIMEOUT => Some(if l.state == State::Tls { "tls handshake timeout" } else { "p2p handshake timeout" }),
                State::Up if now - l.last_rx > IDLE_TIMEOUT => Some("idle 60 s (no ping from peer)"),
                _ => None,
            };
            if let Some(r) = reason {
                self.close(i, r.into());
            }
        }
        // our own pings (uptime 0: we track no validator uptimes; a Go node sends 0
        // when its uptime calculator has none, peer.go:778-790; a fresh stock node
        // sent the 2-byte body 5a00 on mainnet)
        for i in 1..self.slots.len() {
            let due = matches!(&self.slots[i], Some(l) if l.state == State::Up && now >= l.next_ping);
            if due {
                self.slots[i].as_mut().unwrap().next_ping = now + PING_FREQUENCY;
                self.send_local(i, &Out::Ping { uptime: 0 });
            }
        }
        self.dial_some(now);
        if now >= self.next_pull {
            self.next_pull = now + PEERLIST_PULL;
            self.rebuild_bloom();
            let ups: Vec<usize> = self.slots.iter().enumerate().filter(|(_, l)| l.as_ref().is_some_and(|l| l.state == State::Up)).map(|(i, _)| i).collect();
            if !ups.is_empty() {
                let i = ups[(self.rand() % ups.len() as u64) as usize];
                let (f, s) = (self.bloom.0.clone(), self.bloom.1.clone());
                self.send_local(i, &Out::GetPeerList { filter: &f, salt: &s });
            }
        }
        if now >= self.next_save {
            self.next_save = now + CACHE_SAVE;
            if self.cache_dirty {
                self.cache_dirty = false;
                save_cache(&self.inner.cfg.peer_cache, &self.inner.addrs.read().unwrap());
            }
        }
        let up = self.slots.iter().filter(|l| l.as_ref().is_some_and(|l| l.state == State::Up)).count();
        self.inner.st.up.store(up as u64, Relaxed);
        self.inner.st.connecting.store((self.by_node.len() - up) as u64, Relaxed);
    }

    fn dial_some(&mut self, now: Instant) {
        let in_flight = self.by_node.len() - self.inner.st.up.load(Relaxed) as usize;
        if in_flight >= MAX_IN_FLIGHT_DIALS || self.by_node.len() >= self.inner.cfg.max_peers {
            return;
        }
        let mut budget = DIALS_PER_TICK.min(MAX_IN_FLIGHT_DIALS - in_flight);
        let cands: Vec<(NodeId, SocketAddr)> = {
            let addrs = self.inner.addrs.read().unwrap();
            let mut v = vec![];
            for (n, a) in addrs.iter() {
                if budget == 0 {
                    break;
                }
                if *n == self.id.node_id || self.by_node.contains_key(n) || !self.desired(n) {
                    continue;
                }
                if self.dial.get(n).is_some_and(|d| d.next > now) {
                    continue;
                }
                v.push((*n, a.addr));
                budget -= 1;
            }
            v
        };
        for (n, a) in cands {
            self.start_dial(n, a, now);
        }
    }

    fn start_dial(&mut self, n: NodeId, addr: SocketAddr, now: Instant) {
        // Go `dial` (network/network.go:957-962): the delay grows before every
        // attempt; a failure before the handshake keeps it (disconnectedFromConnecting,
        // trackNewIP, network.go:840-858), so the next attempt waits for it
        let (r1, r2) = (self.rand_f64(), self.rand_f64());
        let d = self.dial.entry(n).or_insert(DialState { next: now, delay: Duration::ZERO });
        d.delay = next_redial_delay(d.delay, r1, r2);
        d.next = now + d.delay;
        self.inner.st.dials.fetch_add(1, Relaxed);
        let sock = match TcpStream::connect(addr) {
            Ok(s) => s,
            Err(e) => {
                self.inner.st.dial_fail.fetch_add(1, Relaxed);
                log!(self.inner.cfg, "dial {n} {addr}: {e}");
                return;
            }
        };
        let _ = sock.set_nodelay(true);
        let mut tls = match rustls::ClientConnection::new(self.tls_cfg.clone(), ServerName::IpAddress(addr.ip().into())) {
            Ok(t) => t,
            Err(_) => return,
        };
        tls.set_buffer_limit(Some(MAX_PENDING_TLS));
        let i = self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            self.slots.len() - 1
        });
        let token = Token(i);
        let mut io = Io { tls, sock, writable_armed: true, dead: None, tx: Default::default() };
        if let Err(e) = self.inner.registry.register(&mut io.sock, token, Interest::READABLE | Interest::WRITABLE) {
            log!(self.inner.cfg, "register: {e}");
            self.free.push(i);
            return;
        }
        let conn = Arc::new(Conn { node: n, token, io: Mutex::new(io), up: AtomicBool::new(false) });
        self.inner.conns.write().unwrap().insert(n, conn.clone());
        self.by_node.insert(n, i);
        self.slots[i] = Some(Local { conn, state: State::TcpConnecting, started: now, last_rx: now, got_hs: false, rbuf: Vec::new(), addr, rx: Default::default(), next_ping: now });
    }

    fn close(&mut self, i: usize, reason: String) {
        let Some(l) = self.slots[i].take() else { return };
        self.free.push(i);
        let pend = l.conn.io.lock().unwrap().tls.wants_write();
        {
            let mut io = l.conn.io.lock().unwrap();
            if io.dead.is_none() {
                io.dead = Some(reason.clone());
            }
            if l.state == State::Up {
                io.tls.send_close_notify();
                let _ = flush(&mut io);
            }
            let _ = self.inner.registry.deregister(&mut io.sock);
            let _ = io.sock.shutdown(std::net::Shutdown::Both);
        }
        l.conn.up.store(false, Relaxed);
        let n = l.conn.node;
        self.by_node.remove(&n);
        {
            let mut c = self.inner.conns.write().unwrap();
            if c.get(&n).is_some_and(|x| Arc::ptr_eq(x, &l.conn)) {
                c.remove(&n);
            }
        }
        let now = Instant::now();
        if l.state == State::Up {
            // Go disconnectedFromConnected (network/network.go:862-878): a new
            // trackedIP with delay 0, dialed at once
            self.dial.insert(n, DialState { next: now, delay: Duration::ZERO });
            let mut p = self.inner.pending.lock().unwrap();
            let gone: Vec<(u32, ChainId)> = p.iter().filter(|((pn, _), _)| *pn == n).map(|((_, r), v)| (*r, v.chain)).collect();
            for (r, _) in &gone {
                p.remove(&(n, *r));
            }
            drop(p);
            for (req_id, chain) in gone {
                let _ = self.tx.send(Event::Failed { from: n, chain, req_id });
            }
            let _ = self.tx.send(Event::Down(n, reason.clone()));
        } else {
            self.inner.st.dial_fail.fetch_add(1, Relaxed);
        }
        *self.inner.reasons.lock().unwrap().entry(format!("{:?}: {reason}", l.state)).or_default() += 1;
        if self.inner.cfg.log {
            // what came and went just before the close: rx (age s, op), tx (age s, bytes),
            // TLS bytes not yet written
            let rx: Vec<String> = l.rx.iter().map(|(t, op)| format!("{:.1}:{op}", now.duration_since(*t).as_secs_f64())).collect();
            let io = l.conn.io.lock().unwrap();
            let tx: Vec<String> = io.tx.iter().map(|(t, b)| format!("{:.1}:{b}", now.duration_since(*t).as_secs_f64())).collect();
            drop(io);
            log!(self.inner.cfg, "close {n} {} state {:?} after {:.1}s: {reason}; rx {} ; tx {} ; tls_pending {pend}", l.addr, l.state, now.duration_since(l.started).as_secs_f64(), rx.join(" "), tx.join(" "));
        }
    }

    fn on_writable(&mut self, i: usize) {
        let Some(l) = self.slots.get_mut(i).and_then(|s| s.as_mut()) else { return };
        if l.state == State::TcpConnecting {
            let io = l.conn.io.lock().unwrap();
            match io.sock.take_error() {
                Ok(None) => {}
                Ok(Some(e)) | Err(e) => {
                    drop(io);
                    self.close(i, format!("tcp connect: {e}"));
                    return;
                }
            }
            if let Err(e) = io.sock.peer_addr() {
                if e.kind() == io::ErrorKind::NotConnected {
                    return; // not yet
                }
                drop(io);
                self.close(i, format!("tcp connect: {e}"));
                return;
            }
            drop(io);
            l.state = State::Tls;
            l.started = Instant::now();
        }
        let r = {
            let mut io = l.conn.io.lock().unwrap();
            let r = flush(&mut io);
            if let Ok(true) = r {
                if io.writable_armed && l.state != State::Tls {
                    io.writable_armed = false;
                    let tok = l.conn.token;
                    let _ = self.inner.registry.reregister(&mut io.sock, tok, Interest::READABLE);
                }
            }
            r
        };
        if let Err(e) = r {
            self.close(i, format!("write: {e}"));
        }
    }

    fn on_readable(&mut self, i: usize) {
        loop {
            let Some(l) = self.slots.get_mut(i).and_then(|s| s.as_mut()) else { return };
            if l.state == State::TcpConnecting {
                return; // wait for writable
            }
            // read one chunk and decrypt under the lock, parse after it
            let conn = l.conn.clone();
            let mut g = conn.io.lock().unwrap();
            let io = &mut *g;
            let n = match io.tls.read_tls(&mut io.sock) {
                Ok(0) => {
                    drop(g);
                    self.close(i, "eof (peer closed)".into());
                    return;
                }
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    drop(g);
                    self.close(i, format!("read: {e}"));
                    return;
                }
            };
            let t = now_ns();
            let state = match io.tls.process_new_packets() {
                Ok(s) => s,
                Err(e) => {
                    let _ = flush(io); // send the alert
                    drop(g);
                    self.close(i, format!("tls: {e}"));
                    return;
                }
            };
            let mut peer_closed = state.peer_has_closed();
            if state.plaintext_bytes_to_read() > 0 {
                let want = state.plaintext_bytes_to_read();
                l.rbuf.reserve(want);
                loop {
                    match io.tls.reader().read(&mut self.tmp) {
                        Ok(0) => {
                            peer_closed = true;
                            break;
                        }
                        Ok(k) => l.rbuf.extend_from_slice(&self.tmp[..k]),
                        Err(_) => break,
                    }
                }
            }
            let handshake_done = l.state == State::Tls && !io.tls.is_handshaking();
            let peer_cert = if handshake_done { io.tls.peer_certificates().and_then(|c| c.first()).map(|c| c.as_ref().to_vec()) } else { None };
            let fl = flush(io);
            drop(g);
            self.inner.st.bytes_in.fetch_add(n as u64, Relaxed);
            if let Err(e) = fl {
                self.close(i, format!("write: {e}"));
                return;
            }
            if handshake_done {
                let Some(cert) = peer_cert else {
                    self.close(i, "tls: no peer certificate".into());
                    return;
                };
                let got = NodeId::from_cert(&cert);
                let l = self.slots[i].as_mut().unwrap();
                if got != l.conn.node {
                    self.close(i, format!("node id mismatch: got {got}"));
                    return;
                }
                l.state = State::P2p;
                self.send_handshake(i);
            }
            if !self.parse_frames(i, t) {
                return;
            }
            if peer_closed {
                self.close(i, "peer sent close_notify".into());
                return;
            }
        }
    }

    fn send_handshake(&mut self, i: usize) {
        let c = self.inner.cfg.clone();
        let (f, s) = (self.bloom.0.clone(), self.bloom.1.clone());
        let (tls_sig, bls_sig) = (self.signed_ip.1.clone(), self.signed_ip.2);
        let h = proto::HandshakeOut {
            network_id: c.network_id,
            my_time: now_ns() / 1_000_000_000,
            ip_addr: &[0, 0, 0, 0],
            ip_port: 1,
            upgrade_time: c.upgrade_time,
            ip_signing_time: self.signed_ip.0,
            ip_node_id_sig: &tls_sig,
            client_name: "avalanchego",
            major: c.client_version.0,
            minor: c.client_version.1,
            patch: c.client_version.2,
            known_peers_filter: &f,
            known_peers_salt: &s,
            ip_bls_sig: &bls_sig,
            all_subnets: false,
        };
        self.send_local(i, &Out::Handshake(&h));
    }

    /// Send from the I/O thread.
    fn send_local(&mut self, i: usize, m: &Out) {
        let Some(l) = &self.slots[i] else { return };
        let conn = l.conn.clone();
        let mut f = Vec::with_capacity(m.len() + 4);
        m.encode_frame(&mut f);
        let mut io = conn.io.lock().unwrap();
        note_tx(&mut io, f.len());
        if io.tls.writer().write_all(&f).is_err() {
            drop(io);
            self.close(i, "send buffer full".into());
            return;
        }
        match flush(&mut io) {
            Ok(true) => {}
            Ok(false) => arm_writable(&self.inner.registry, &mut io, conn.token),
            Err(e) => {
                drop(io);
                self.close(i, format!("write: {e}"));
            }
        }
    }

    /// Parse all whole frames in rbuf. Returns false if the slot was closed.
    fn parse_frames(&mut self, i: usize, t: u64) -> bool {
        let mut rbuf = std::mem::take(&mut self.slots[i].as_mut().unwrap().rbuf);
        let mut off = 0;
        let mut ok = true;
        while rbuf.len() - off >= 4 {
            let n = u32::from_be_bytes(rbuf[off..off + 4].try_into().unwrap()) as usize;
            if n > proto::MAX_MESSAGE_SIZE {
                self.close(i, format!("frame too large: {n} bytes"));
                return false;
            }
            if rbuf.len() - off < 4 + n {
                break;
            }
            let frame = &rbuf[off + 4..off + 4 + n];
            off += 4 + n;
            if !self.handle(i, frame, t) {
                ok = false;
                break;
            }
        }
        if !ok {
            return false;
        }
        rbuf.drain(..off);
        if let Some(l) = self.slots[i].as_mut() {
            l.rbuf = rbuf;
            true
        } else {
            false
        }
    }

    /// Handle one frame. Returns false if the slot was closed.
    fn handle(&mut self, i: usize, frame: &[u8], t: u64) -> bool {
        self.inner.st.frames_in.fetch_add(1, Relaxed);
        let mut zbuf = std::mem::take(&mut self.zbuf);
        let r = self.handle_inner(i, frame, t, &mut zbuf);
        self.zbuf = zbuf;
        r
    }

    fn handle_inner(&mut self, i: usize, frame: &[u8], t: u64, zbuf: &mut Vec<u8>) -> bool {
        if matches!(proto::decode(frame), Ok(proto::Wrapped::Zstd(_))) {
            self.inner.st.zstd_in.fetch_add(1, Relaxed);
        }
        let m = match proto::decode_any(frame, zbuf, &mut self.zdec) {
            Ok(m) => m,
            Err(e) => {
                // the node skips a message it cannot parse (peer.go:446-458)
                self.inner.st.parse_errors.fetch_add(1, Relaxed);
                log!(self.inner.cfg, "parse error from {}: {e:?}", self.slots[i].as_ref().unwrap().conn.node);
                return true;
            }
        };
        let op = match &m {
            In::Handshake(_) => proto::F_HANDSHAKE,
            In::PeerList(_) => proto::F_PEER_LIST,
            In::GetPeerList => proto::F_GET_PEER_LIST,
            In::Ping { .. } => proto::F_PING,
            In::Pong => proto::F_PONG,
            In::Chits(_) => proto::F_CHITS,
            In::Put { .. } => proto::F_PUT,
            In::Ancestors { .. } => proto::F_ANCESTORS,
            In::AcceptedFrontier { .. } => proto::F_ACCEPTED_FRONTIER,
            In::Accepted { .. } => proto::F_ACCEPTED,
            In::PushQuery { .. } => proto::F_PUSH_QUERY,
            In::AppGossip { .. } => proto::F_APP_GOSSIP,
            In::Get { .. } => proto::F_GET,
            In::Other(f) => *f,
        };
        if let Some(c) = self.inner.st.ops.get(op as usize) {
            c.fetch_add(1, Relaxed);
        }
        let l = self.slots[i].as_mut().unwrap();
        l.last_rx = Instant::now();
        if l.rx.len() == 6 {
            l.rx.pop_front();
        }
        l.rx.push_back((l.last_rx, op));
        let from = l.conn.node;
        let state = l.state;
        match m {
            In::Handshake(h) => {
                if l.got_hs {
                    self.close(i, "second handshake".into());
                    return false;
                }
                if h.network_id != self.inner.cfg.network_id {
                    self.close(i, format!("wrong network id {}", h.network_id));
                    return false;
                }
                l.got_hs = true;
                let skew = (h.my_time as i64 - (t / 1_000_000_000) as i64).abs();
                if let (Some(ip), true) = (ip_from(h.ip_addr), h.ip_port != 0) {
                    let addr = SocketAddr::new(ip, h.ip_port as u16);
                    if routable(&ip) {
                        let _ = self.learn(from, addr, h.ip_signing_time);
                    }
                }
                log!(self.inner.cfg, "handshake from {from} {} v{}.{}.{} skew {skew}s", String::from_utf8_lossy(h.client_name), h.major, h.minor, h.patch);
                // ack with a PeerList (we gossip no IPs)
                self.send_local(i, &Out::PeerListEmpty);
            }
            In::PeerList(body) => {
                if state != State::Up {
                    if !l.got_hs {
                        return true; // peer.go:1127-1130 ignores it too
                    }
                    l.state = State::Up;
                    l.next_ping = Instant::now() + PING_FREQUENCY;
                    l.conn.up.store(true, Relaxed);
                    self.inner.st.handshakes.fetch_add(1, Relaxed);
                    let _ = self.tx.send(Event::Up(from));
                }
                let (mut n_all, mut n_new) = (0, 0);
                for e in proto::peer_list(body) {
                    let Ok(e) = e else { break };
                    n_all += 1;
                    let Some(ip) = ip_from(e.ip_addr) else { continue };
                    if e.ip_port == 0 || !routable(&ip) || e.cert.len() > 2048 {
                        log!(self.inner.cfg, "peerlist from {from}: skip {} {ip}:{} ts {}", NodeId::from_cert(e.cert), e.ip_port, e.timestamp);
                        continue;
                    }
                    // signature not checked: the TLS handshake proves the node ID on dial
                    let n = NodeId::from_cert(e.cert);
                    n_new += self.learn(n, SocketAddr::new(ip, e.ip_port as u16), e.timestamp) as usize;
                }
                if n_all > 0 {
                    log!(self.inner.cfg, "peerlist from {from}: {n_all} entries, {n_new} new or newer");
                }
            }
            In::Ping { .. } => self.send_local(i, &Out::Pong),
            In::Pong | In::GetPeerList => {} // Pong: the answer to our keep-alive ping; a non-validator's peer list is empty (peer.go:1104)
            In::Chits(c) => {
                let (Some(chain), Some(preferred), Some(accepted)) = (Id::from_slice(c.chain), Id::from_slice(c.preferred), Id::from_slice(c.accepted)) else { return true };
                let pah = Id::from_slice(c.preferred_at_height).unwrap_or_default();
                if let Some(sent) = self.take_pending(from, c.req, Kind::Pull) {
                    let _ = self.tx.send(Event::Chits { from, chain, req_id: c.req, preferred, preferred_at_height: pah, accepted, accepted_height: c.accepted_height, recv_ns: t, rtt_ns: t.saturating_sub(sent) });
                }
            }
            In::Put { chain, req, container } => {
                let Some(chain) = Id::from_slice(chain) else { return true };
                if container.is_empty() {
                    let hx: String = frame.iter().map(|b| format!("{b:02x}")).collect();
                    log!(self.inner.cfg, "empty put from {from} req {req}: frame {} bytes {hx}", frame.len());
                }
                if let Some(sent) = self.take_pending(from, req, Kind::Get) {
                    let _ = self.tx.send(Event::Put { from, chain, req_id: req, block: container.to_vec(), recv_ns: t, rtt_ns: t.saturating_sub(sent) });
                } else if !container.is_empty() {
                    let _ = self.tx.send(Event::Pushed { from, chain, block: container.to_vec(), recv_ns: t });
                }
            }
            In::PushQuery { chain, container, .. } => {
                if let Some(chain) = Id::from_slice(chain) {
                    let _ = self.tx.send(Event::Pushed { from, chain, block: container.to_vec(), recv_ns: t });
                }
            }
            In::Ancestors { chain, req, body } => {
                let Some(chain) = Id::from_slice(chain) else { return true };
                if let Some(sent) = self.take_pending(from, req, Kind::Anc) {
                    let blocks = proto::ancestors(body).map(|b| b.to_vec()).collect();
                    let _ = self.tx.send(Event::Ancestors { from, chain, req_id: req, blocks, recv_ns: t, rtt_ns: t.saturating_sub(sent) });
                }
            }
            In::AppGossip { chain, bytes } => {
                if self.inner.cfg.app_gossip_events {
                    if let Some(chain) = Id::from_slice(chain) {
                        let _ = self.tx.send(Event::AppGossip { from, chain, bytes: bytes.to_vec(), recv_ns: t });
                    }
                }
            }
            In::Get { chain, req, deadline_ns, container_id } => {
                if let (Some(chain), Some(id)) = (Id::from_slice(chain), Id::from_slice(container_id)) {
                    let _ = self.tx.send(Event::Get { from, chain, req_id: req, container_id: id, deadline_ns, recv_ns: t });
                }
            }
            In::AcceptedFrontier { chain, req, container_id } => {
                let Some(chain) = Id::from_slice(chain) else { return true };
                if let Some(sent) = self.take_pending(from, req, Kind::Frontier) {
                    // a bad ID is a failed request (handler.go:590)
                    let _ = self.tx.send(match Id::from_slice(container_id) {
                        Some(id) => Event::AcceptedFrontier { from, chain, req_id: req, container_id: id, recv_ns: t, rtt_ns: t.saturating_sub(sent) },
                        None => Event::Failed { from, chain, req_id: req },
                    });
                }
            }
            In::Accepted { chain, req, body } => {
                let Some(chain) = Id::from_slice(chain) else { return true };
                if let Some(sent) = self.take_pending(from, req, Kind::Accepted) {
                    // a bad ID is a failed request (handler.go:623)
                    let ids: Option<Vec<Id>> = proto::accepted_ids(body).map(Id::from_slice).collect();
                    match ids {
                        Some(container_ids) => {
                            let _ = self.tx.send(Event::Accepted { from, chain, req_id: req, container_ids, recv_ns: t, rtt_ns: t.saturating_sub(sent) });
                        }
                        None => {
                            let _ = self.tx.send(Event::Failed { from, chain, req_id: req });
                        }
                    }
                }
            }
            In::Other(_) => {}
        }
        self.slots[i].is_some()
    }

    /// The write time of the request this answers, None if none is pending.
    fn take_pending(&self, from: NodeId, req: u32, kind: Kind) -> Option<u64> {
        let mut p = self.inner.pending.lock().unwrap();
        match p.get(&(from, req)) {
            Some(v) if v.kind == kind => p.remove(&(from, req)).map(|v| v.sent_ns),
            _ => {
                self.inner.st.late.fetch_add(1, Relaxed);
                None
            }
        }
    }

    /// Keep the newest signed address of a node.
    /// Returns true if the entry is new or newer.
    fn learn(&mut self, n: NodeId, addr: SocketAddr, ts: u64) -> bool {
        if n == self.id.node_id {
            return false;
        }
        let mut a = self.inner.addrs.write().unwrap();
        let e = a.entry(n).or_insert(AddrInfo { addr, ts: 0 });
        if ts > e.ts {
            *e = AddrInfo { addr, ts };
            self.cache_dirty = true;
            return true;
        }
        false
    }
}
