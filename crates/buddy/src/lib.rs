//! Client of the networking buddy, protocol v0: WebSocket JSON-RPC 2.0 on 127.0.0.1:9660.
pub mod chain;
pub mod client;
pub mod clock;
pub mod proto;
pub mod ws;

pub use chain::{Chain, Counts, Ev};
pub use client::{start, Config, Event, Handle};
pub use proto::{Acc, Blk, Status, TxSent};

use anyhow::{Context, Result};

/// Offline replay of a recorded stream (`samples/*.jsonl`: one
/// `{"rxNs", "frame"}` per line) through the parser and the chain.
pub struct Replay {
    pub chain: Chain,
    pub finals: Vec<(u64, alloy_primitives::B256)>,
    pub lost: Vec<(u64, alloy_primitives::B256)>,
    pub blocks: Vec<std::sync::Arc<Blk>>,
    pub accepted: u64,
    /// recvNs -> sendNs and sendNs -> recorded rxNs of live block frames (ns).
    pub hop_buddy: Vec<i64>,
    pub wire: Vec<i64>,
    pub parse_ns: Vec<i64>,
    pub decode_ns: Vec<i64>,
}

pub fn replay(path: &str) -> Result<Replay> {
    let s = std::fs::read_to_string(path).with_context(|| path.to_string())?;
    let mut r = Replay { chain: Chain::new(None), finals: vec![], lost: vec![], blocks: vec![], accepted: 0, hop_buddy: vec![], wire: vec![], parse_ns: vec![], decode_ns: vec![] };
    let mut evs = Vec::new();
    for (i, line) in s.lines().enumerate() {
        let v: serde_json::Value = serde_json::from_str(line).with_context(|| format!("{path}:{}", i + 1))?;
        let Some(f) = v.get("frame") else { continue };
        let rx = v["rxNs"].as_u64().unwrap_or(0);
        let frame = serde_json::to_vec(f)?;
        let m = proto::parse(&frame, rx, clock::mono_ns()).with_context(|| format!("{path}:{}", i + 1))?;
        match m {
            proto::Msg::Block { b, .. } => {
                if !b.backfill {
                    r.hop_buddy.push(b.send_ns as i64 - b.recv_ns as i64);
                    r.wire.push(rx as i64 - b.send_ns as i64);
                }
                r.parse_ns.push(b.parse_ns as i64);
                r.decode_ns.push(b.decode_ns as i64);
                r.chain.on_block(b, &mut evs)?
            }
            proto::Msg::Accepted { a, .. } => {
                r.accepted += 1;
                r.chain.on_accepted(a.height, a.hash, &mut evs)?
            }
            _ => {}
        }
        for e in evs.drain(..) {
            match e {
                Ev::Block(b) => r.blocks.push(b),
                Ev::Final(b) => r.finals.push((b.height, b.hash)),
                Ev::Lost { height, hash } => r.lost.push((height, hash)),
            }
        }
    }
    Ok(r)
}
