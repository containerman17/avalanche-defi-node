//! The node's one HTTP port (default 127.0.0.1:9660, loopback like the stock
//! node's API). One small router; later routes (an RPC such as
//! `/ext/bc/C/rpc`) go into [`route`].
//!
//! - `GET /metrics`: Prometheus text format 0.0.4
//! - `GET /health`: 200 with a small JSON at the tip, 503 with the reason
//! - `GET /v0/...`: the same handlers as the Unix socket local API
//!
//! HTTP/1.1 by hand (std only), one thread per connection, `Connection:
//! close`. The follower thread never answers: about once a second it builds a
//! [`Metrics`] off the block path and swaps the `Arc` (a pointer swap under a
//! lock, as the local API's P snapshot).

use crate::follower::Counters;
use crate::localapi;
use crate::Shared;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// Default listen address of the HTTP port.
pub const DEFAULT_ADDR: &str = "127.0.0.1:9660";

/// Health: connected stake must reach the stock node's healthy share,
/// `MinPercentConnectedHealthy` = alphaRatio * (1 - 0.2) + 0.2 with K 20,
/// AlphaConfidence 15 = 0.8 (v1.15.3 snow/consensus/snowball/parameters.go:18,
/// 39-41, 118-124; used by snow/networking/handler/health.go:58).
pub const HEALTHY_CONNECTED_STAKE: f64 = 0.8;
/// Health: the last accepted C block must be younger than this (our rule; the
/// stock node has no such check). Mainnet C blocks come about every 1 to 2 s.
pub const HEALTHY_ACCEPT_AGE: Duration = Duration::from_secs(30);

/// One snapshot for `/metrics` and `/health`, built by the follower thread.
#[derive(Debug, Default, Clone)]
pub struct Metrics {
    /// false until the follower's first snapshot
    pub ready: bool,
    pub p_height: u64,
    pub c_accepted_height: u64,
    /// wall clock of the last change of the accepted C height, ns (0: none yet)
    pub c_accepted_at_ns: u64,
    pub validators: u64,
    pub total_weight: u64,
    /// weight of the validators we have an up connection to
    pub connected_weight: u64,
    pub peers_up_validators: u64,
    pub peers_up_other: u64,
    /// the validators we have an up connection to (the fan-out of [`crate::TxOut::send_txs_all`])
    pub validators_up: Vec<avanet::NodeId>,
    pub counters: Counters,
    pub net: avanet::Stats,
    /// the store's numbers (set by the binary that owns the store, see [`StoreNums`])
    pub store: Option<StoreNums>,
    /// RssAnon of this process, bytes (read at the scrape)
    pub rss_anon_bytes: Option<u64>,
}

/// The store's numbers, sampled about once a second by the binary that owns the
/// store (the binary: `try_read`, skipped while the block path holds the store).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct StoreNums {
    /// last block executed into the store (final)
    pub height: u64,
    /// wall clock of the last change of `height`, ns
    pub height_at_ns: u64,
    pub overlay_bytes: u64,
    pub live_bytes: u64,
    pub log_bytes: u64,
    pub fold_count: u64,
    pub fold_requested: bool,
    pub fold_running: bool,
    /// log sections in the db dir (sealed and the open one)
    pub sections: u64,
    /// major page faults of the block thread (execution and layers) since the start
    pub block_majflt: u64,
}

/// RssAnon of this process from /proc/self/status, bytes.
pub fn rss_anon() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb: u64 = s.lines().find_map(|l| l.strip_prefix("RssAnon:"))?.trim().trim_end_matches("kB").trim().parse().ok()?;
    Some(kb * 1024)
}

impl Metrics {
    pub fn connected_share(&self) -> f64 {
        if self.total_weight == 0 {
            0.0
        } else {
            self.connected_weight as f64 / self.total_weight as f64
        }
    }

    /// Seconds since the last accepted C block (None: none yet).
    pub fn accept_age_s(&self, now_ns: u64) -> Option<f64> {
        (self.c_accepted_at_ns > 0).then(|| now_ns.saturating_sub(self.c_accepted_at_ns) as f64 / 1e9)
    }

    /// The Prometheus text.
    pub fn text(&self, now_ns: u64) -> String {
        let mut o = String::new();
        fn g(o: &mut String, name: &str, kind: &str, help: &str, v: String) {
            let _ = write!(o, "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}\n");
        }
        g(&mut o, "defi_node_up", "gauge", "1 once the follower published its first snapshot", (self.ready as u8).to_string());
        g(&mut o, "defi_node_connected_stake_ratio", "gauge", "primary network weight of up validator peers over total weight at the current P height", format!("{}", self.connected_share()));
        g(&mut o, "defi_node_connected_stake_avax", "gauge", "primary network weight of up validator peers, AVAX", format!("{}", self.connected_weight as f64 / 1e9));
        g(&mut o, "defi_node_total_stake_avax", "gauge", "primary network total weight at the current P height, AVAX", format!("{}", self.total_weight as f64 / 1e9));
        g(&mut o, "defi_node_validators", "gauge", "primary network validators at the current P height", self.validators.to_string());
        let _ = write!(
            o,
            "# HELP defi_node_peers_up peers with an up connection\n# TYPE defi_node_peers_up gauge\ndefi_node_peers_up{{kind=\"validator\"}} {}\ndefi_node_peers_up{{kind=\"other\"}} {}\n",
            self.peers_up_validators, self.peers_up_other
        );
        g(&mut o, "defi_node_p_height", "gauge", "accepted P-Chain height", self.p_height.to_string());
        g(&mut o, "defi_node_c_accepted_height", "gauge", "accepted C-Chain height", self.c_accepted_height.to_string());
        g(&mut o, "defi_node_c_last_accepted_age_seconds", "gauge", "seconds since the accepted C height last changed (-1: none yet)", self.accept_age_s(now_ns).map_or("-1".into(), |a| format!("{a:.3}")));
        let n = &self.net;
        g(&mut o, "defi_node_dials_total", "counter", "outbound dial attempts", n.dials.to_string());
        g(&mut o, "defi_node_dial_failures_total", "counter", "dial attempts that did not reach an up connection", n.dial_fail.to_string());
        g(&mut o, "defi_node_handshakes_total", "counter", "connections that came up", n.handshakes.to_string());
        let _ = write!(o, "# HELP defi_node_closes_total closed connections by state and reason\n# TYPE defi_node_closes_total counter\n");
        for (r, c) in &n.close_reasons {
            let (state, reason) = r.split_once(": ").unwrap_or(("", r));
            let _ = writeln!(o, "defi_node_closes_total{{state=\"{}\",reason=\"{}\"}} {c}", esc(state), esc(reason));
        }
        let c = &self.counters;
        g(&mut o, "defi_node_downs_total", "counter", "up connections that closed", c.downs.to_string());
        g(&mut o, "defi_node_queries_sent_total", "counter", "consensus queries sent", c.queries.to_string());
        g(&mut o, "defi_node_queries_failed_total", "counter", "consensus queries that failed or timed out", c.query_failed.to_string());
        g(&mut o, "defi_node_chits_total", "counter", "chits received (answered queries)", c.chits.to_string());
        g(&mut o, "defi_node_gets_sent_total", "counter", "Get requests sent", c.gets.to_string());
        g(&mut o, "defi_node_puts_total", "counter", "Put answers received", c.puts.to_string());
        g(&mut o, "defi_node_gets_failed_total", "counter", "Get requests that failed", c.get_failed.to_string());
        g(&mut o, "defi_node_verify_ok_total", "counter", "C blocks verified", c.verify_ok.to_string());
        g(&mut o, "defi_node_verify_fail_total", "counter", "C blocks that failed verification", c.verify_fail.to_string());
        g(&mut o, "defi_node_c_accepted_total", "counter", "C blocks accepted by the engine", c.accepted.to_string());
        g(&mut o, "defi_node_c_rejected_total", "counter", "C blocks rejected by the engine", c.rejected.to_string());
        if let Some(s) = &self.store {
            g(&mut o, "defi_node_store_height", "gauge", "last C block executed into the store (final)", s.height.to_string());
            g(&mut o, "defi_node_store_height_age_seconds", "gauge", "seconds since the store height last changed", format!("{:.3}", now_ns.saturating_sub(s.height_at_ns) as f64 / 1e9));
            g(&mut o, "defi_node_store_overlay_bytes", "gauge", "estimated heap bytes of the overlay above the base (live plus frozen)", s.overlay_bytes.to_string());
            g(&mut o, "defi_node_store_live_overlay_bytes", "gauge", "estimated heap bytes of the live overlay (the memory gate compares it)", s.live_bytes.to_string());
            g(&mut o, "defi_node_store_log_bytes", "gauge", "bytes of the log sections in the db dir above the base (the log gate compares it)", s.log_bytes.to_string());
            g(&mut o, "defi_node_store_sections", "gauge", "log sections in the db dir", s.sections.to_string());
            g(&mut o, "defi_node_store_folds_total", "counter", "folds switched since the store opened", s.fold_count.to_string());
            g(&mut o, "defi_node_store_fold_requested", "gauge", "1 while a fold request waits for the epoch end", (s.fold_requested as u8).to_string());
            g(&mut o, "defi_node_store_fold_running", "gauge", "1 while a fold runs", (s.fold_running as u8).to_string());
            g(&mut o, "defi_node_block_majflt_total", "counter", "major page faults of the block thread while executing and building layers", s.block_majflt.to_string());
        }
        if let Some(b) = self.rss_anon_bytes {
            g(&mut o, "defi_node_rss_anon_bytes", "gauge", "RssAnon of the process", b.to_string());
        }
        o
    }

    /// (healthy, JSON body).
    pub fn health(&self, now_ns: u64) -> (bool, String) {
        let share = self.connected_share();
        let age = self.accept_age_s(now_ns);
        let mut why = vec![];
        if !self.ready {
            why.push("follower not started".to_string());
        }
        if share < HEALTHY_CONNECTED_STAKE {
            why.push(format!("connected stake {share:.3} < {HEALTHY_CONNECTED_STAKE}"));
        }
        match age {
            None => why.push("no accepted C block yet".into()),
            Some(a) if a >= HEALTHY_ACCEPT_AGE.as_secs_f64() => why.push(format!("last accepted C block {a:.1} s ago >= {} s", HEALTHY_ACCEPT_AGE.as_secs())),
            _ => {}
        }
        let ok = why.is_empty();
        let reasons = why.iter().map(|w| format!("\"{}\"", esc(w))).collect::<Vec<_>>().join(",");
        let body = format!(
            "{{\"healthy\":{ok},\"connectedStake\":{share:.4},\"lastAcceptedAgeSeconds\":{},\"pHeight\":{},\"cAcceptedHeight\":{},\"reasons\":[{reasons}]}}",
            age.map_or("null".into(), |a| format!("{a:.3}")),
            self.p_height,
            self.c_accepted_height
        );
        (ok, body)
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// Binds `addr` and serves on a background thread; the bound address. A bind
/// failure is one loud line and None: the node runs on without the port.
pub fn serve(addr: SocketAddr, shared: Arc<Shared>) -> Option<SocketAddr> {
    let l = match TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("HTTP PORT FAILED: cannot listen on {addr}: {e} (the node runs on without /metrics, /health, /v0)");
            return None;
        }
    };
    let addr = l.local_addr().ok()?;
    println!("HTTP listening on {addr} (/metrics, /health, /v0/...)");
    let _ = std::thread::Builder::new().name("http".into()).spawn(move || {
        for c in l.incoming().flatten() {
            let shared = shared.clone();
            let _ = std::thread::Builder::new().name("http-conn".into()).spawn(move || {
                let _ = conn(c, &shared);
            });
        }
    });
    Some(addr)
}

fn conn(c: TcpStream, shared: &Shared) -> std::io::Result<()> {
    c.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut r = BufReader::new(c.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
    }
    let mut w = c;
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    route(method, target, &mut w, shared)
}

/// The router.
pub fn route(method: &str, target: &str, w: &mut impl Write, shared: &Shared) -> std::io::Result<()> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let now = avanet::now_ns();
    match path {
        "/metrics" | "/health" if method != "GET" => send(w, 405, "text/plain; charset=utf-8", "Method Not Allowed\n"),
        "/metrics" => {
            let mut m = (**shared.metrics.lock().unwrap()).clone();
            m.store = shared.store.lock().unwrap().clone();
            m.rss_anon_bytes = rss_anon();
            send(w, 200, "text/plain; version=0.0.4; charset=utf-8", &m.text(now))
        }
        "/health" => {
            let m = shared.metrics.lock().unwrap().clone();
            let (ok, body) = m.health(now);
            send(w, if ok { 200 } else { 503 }, "application/json", &(body + "\n"))
        }
        _ => localapi::v0(method, path, query, w, &shared.local).unwrap_or_else(|| send(w, 404, "text/plain; charset=utf-8", "404 page not found\n")),
    }
}

fn send(w: &mut impl Write, code: u16, ctype: &str, body: &str) -> std::io::Result<()> {
    let text = match code {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Service Unavailable",
    };
    write!(w, "HTTP/1.1 {code} {text}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Metrics {
        let mut m = Metrics { ready: true, p_height: 25_975_956, c_accepted_height: 101_747_283, c_accepted_at_ns: 1_000_000_000_000, validators: 616, total_weight: 223_030_000_000_000_000, connected_weight: 200_000_000_000_000_000, peers_up_validators: 590, peers_up_other: 3, ..Default::default() };
        m.counters.queries = 7;
        m.counters.verify_ok = 5;
        m.net.dials = 9;
        m.net.close_reasons = vec![("Up: peer sent close_notify".into(), 27), ("Tls: read: \"x\"".into(), 1)];
        m.store = Some(StoreNums { height: 101_747_280, height_at_ns: 1_001_000_000_000, overlay_bytes: 300 << 20, live_bytes: 200 << 20, log_bytes: 195 << 20, fold_count: 11, fold_requested: true, fold_running: false, sections: 2, block_majflt: 7 });
        m.rss_anon_bytes = Some(2_099 << 20);
        m
    }

    /// Every sample line parses as `name{labels} value`, names follow
    /// `defi_node_<thing>_<unit>`, counters end in `_total`, each name has HELP and TYPE.
    #[test]
    fn metrics_text_parses() {
        let t = sample().text(1_002_500_000_000);
        let mut types = std::collections::HashMap::new();
        let mut vals = std::collections::HashMap::new();
        for l in t.lines() {
            if let Some(r) = l.strip_prefix("# TYPE ") {
                let (n, k) = r.split_once(' ').unwrap();
                types.insert(n.to_string(), k.to_string());
                continue;
            }
            if l.starts_with("# HELP ") {
                continue;
            }
            let (series, v) = l.rsplit_once(' ').unwrap();
            let v: f64 = v.parse().unwrap_or_else(|_| panic!("value of {l}"));
            let name = series.split('{').next().unwrap();
            if let Some(lab) = series.strip_prefix(name) {
                if !lab.is_empty() {
                    assert!(lab.starts_with('{') && lab.ends_with('}'), "{l}");
                    for kv in lab[1..lab.len() - 1].split("\",") {
                        let (k, _) = kv.split_once("=\"").unwrap_or_else(|| panic!("label {kv} in {l}"));
                        assert!(k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'), "{l}");
                    }
                }
            }
            assert!(name.starts_with("defi_node_"), "{name}");
            let k = types.get(name).unwrap_or_else(|| panic!("no TYPE for {name}"));
            assert_eq!(k == "counter", name.ends_with("_total"), "{name} {k}");
            vals.insert(series.to_string(), v);
        }
        assert!((vals["defi_node_connected_stake_ratio"] - 200.0 / 223.03).abs() < 1e-9);
        assert_eq!(vals["defi_node_connected_stake_avax"], 200_000_000.0);
        assert_eq!(vals["defi_node_c_last_accepted_age_seconds"], 2.5);
        assert_eq!(vals["defi_node_peers_up{kind=\"validator\"}"], 590.0);
        assert_eq!(vals["defi_node_closes_total{state=\"Up\",reason=\"peer sent close_notify\"}"], 27.0);
        assert_eq!(vals["defi_node_closes_total{state=\"Tls\",reason=\"read: \\\"x\\\"\"}"], 1.0);
        assert_eq!(vals["defi_node_queries_sent_total"], 7.0);
        assert_eq!(vals["defi_node_store_height"], 101_747_280.0);
        assert_eq!(vals["defi_node_store_height_age_seconds"], 1.5);
        assert_eq!(vals["defi_node_store_live_overlay_bytes"], (200u64 << 20) as f64);
        assert_eq!(vals["defi_node_store_folds_total"], 11.0);
        assert_eq!(vals["defi_node_store_fold_requested"], 1.0);
        assert_eq!(vals["defi_node_store_fold_running"], 0.0);
        assert_eq!(vals["defi_node_store_sections"], 2.0);
        assert_eq!(vals["defi_node_block_majflt_total"], 7.0);
        assert_eq!(vals["defi_node_rss_anon_bytes"], (2_099u64 << 20) as f64);
        // without a store (the follower alone) the store lines are absent
        let mut m = sample();
        m.store = None;
        assert!(!m.text(0).contains("defi_node_store_"));
        assert!(rss_anon().is_some_and(|b| b > 0), "RssAnon of this test process");
    }

    #[test]
    fn health_rules() {
        let m = sample();
        let (ok, b) = m.health(1_002_000_000_000);
        assert!(ok, "{b}");
        let (ok, b) = m.health(1_031_000_000_000);
        assert!(!ok && b.contains("last accepted C block 31.0 s ago"), "{b}");
        let mut low = sample();
        low.connected_weight = low.total_weight / 2;
        let (ok, b) = low.health(1_001_000_000_000);
        assert!(!ok && b.contains("connected stake 0.500 < 0.8"), "{b}");
        let (ok, b) = Metrics::default().health(1);
        assert!(!ok && b.contains("follower not started") && b.contains("no accepted C block yet"), "{b}");
    }

    #[test]
    fn router() {
        let sh = Shared::default();
        *sh.metrics.lock().unwrap() = Arc::new(sample());
        let get = |p: &str| {
            let mut v = vec![];
            route("GET", p, &mut v, &sh).unwrap();
            String::from_utf8(v).unwrap()
        };
        let m = get("/metrics");
        assert!(m.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4") && m.contains("defi_node_p_height 25975956"), "{m}");
        assert!(get("/health").starts_with("HTTP/1.1 503"));
        assert!(get("/v0/pheight").starts_with("HTTP/1.1 200") && get("/v0/pheight").contains("\"pHeight\":0"));
        assert!(get("/nope").starts_with("HTTP/1.1 404"));
        let mut v = vec![];
        route("POST", "/metrics", &mut v, &sh).unwrap();
        assert!(String::from_utf8(v).unwrap().starts_with("HTTP/1.1 405"));
    }
}
