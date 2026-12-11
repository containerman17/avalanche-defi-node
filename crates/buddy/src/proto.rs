//! Protocol v0 and v1 frames parsed into typed messages. The v1 wire shape is kept in this file only
//! (`subscribe_v1`, the `kind` field, the optional `status`). A block frame is proven on the spot: `raw`
//! decodes as a C-Chain block (`sae::header::decode_block`, senders
//! recovered), keccak(header) = `hash`, header number = `height`, header
//! parent = `parentHash`. Any mismatch is an error the caller treats as fatal.

use alloy_primitives::{hex, B256};
use anyhow::{anyhow, bail, ensure, Context, Result};
use sae::header::{decode_block, CBlock};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::clock::mono_ns;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Seen,
    Accepted,
}

/// One verified block frame.
pub struct Blk {
    pub height: u64,
    pub hash: B256,
    pub parent: B256,
    /// The inner C-Chain block bytes exactly as sent.
    pub raw: Vec<u8>,
    pub block: CBlock,
    pub status: Status,
    pub backfill: bool,
    /// Buddy stamps (CLOCK_REALTIME ns).
    pub recv_ns: u64,
    pub send_ns: u64,
    /// Our stamps when the last byte of the frame was read.
    pub rx_wall: u64,
    pub rx_mono: u64,
    /// JSON parse + hex decode, and block decode + sender recovery (ns).
    pub parse_ns: u64,
    pub decode_ns: u64,
}

impl Blk {
    /// An owned copy of the decoded block (CBlock is not Clone).
    pub fn cblock(&self) -> CBlock {
        let b = &self.block;
        CBlock { header: b.header.clone(), hash: b.hash, txs: b.txs.clone(), version: b.version, ext_data: b.ext_data.clone() }
    }
}

#[derive(Clone, Debug)]
pub struct Acc {
    pub height: u64,
    pub hash: B256,
    pub recv_ns: u64,
    pub send_ns: u64,
    pub rx_wall: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TxSent {
    pub hash: B256,
    #[serde(rename = "recvNs")]
    pub recv_ns: u64,
    #[serde(rename = "sentNs", default)]
    pub sent_ns: Vec<u64>,
    #[serde(default)]
    pub targets: u64,
    #[serde(skip)]
    pub rx_wall: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

pub enum Msg {
    Reply { id: u64, result: std::result::Result<serde_json::Value, RpcError> },
    Block { sub: String, b: Blk },
    Accepted { sub: String, a: Acc },
    /// A subscription ended with an error (failed backfill).
    SubError { sub: String, err: RpcError },
    /// Backfill progress (sent every 1 s during the backward fetch): a keepalive.
    Progress { sub: String, fetched: u64, total: u64 },
    TxSent(TxSent),
}

#[derive(Deserialize)]
struct Top<'a> {
    #[serde(default)]
    id: Option<u64>,
    #[serde(borrow, default)]
    method: Option<&'a str>,
    #[serde(borrow, default)]
    result: Option<&'a RawValue>,
    #[serde(default)]
    error: Option<RpcError>,
    #[serde(borrow, default)]
    params: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct SubParams<'a> {
    #[serde(borrow)]
    subscription: &'a str,
    #[serde(borrow, default)]
    result: Option<&'a RawValue>,
    #[serde(default)]
    error: Option<RpcError>,
    #[serde(default)]
    backfill: Option<ProgressJson>,
}

#[derive(Deserialize)]
struct ProgressJson {
    #[serde(default)]
    fetched: u64,
    #[serde(default)]
    total: u64,
}

#[derive(Deserialize)]
struct BlockJson<'a> {
    height: u64,
    #[serde(borrow)]
    hash: &'a str,
    #[serde(borrow, rename = "parentHash", default)]
    parent_hash: Option<&'a str>,
    #[serde(borrow, default)]
    raw: Option<&'a str>,
    #[serde(rename = "recvNs")]
    recv_ns: u64,
    #[serde(rename = "sendNs", default)]
    send_ns: u64,
    #[serde(borrow, default)]
    status: Option<&'a str>,
    #[serde(default)]
    backfill: bool,
    /// v1: an explicit event kind ("block" / "accepted"), if the buddy sends one; without
    /// it a result with `raw` is a block, one without is an accepted event
    #[serde(borrow, default, alias = "type", alias = "event")]
    kind: Option<&'a str>,
}

/// v1 `buddy_subscribe` params: `[{"from": N}]`, or `[{}]` for live blocks only.
pub fn subscribe_v1(from: Option<u64>) -> serde_json::Value {
    match from {
        Some(f) => serde_json::json!([{ "from": f }]),
        None => serde_json::json!([{}]),
    }
}

fn h256(s: &str) -> Result<B256> {
    s.parse().map_err(|e| anyhow!("hash {s}: {e}"))
}

/// Parses one text frame; `rx_wall`/`rx_mono` are our receive stamps.
pub fn parse(frame: &[u8], rx_wall: u64, rx_mono: u64) -> Result<Msg> {
    let t: Top = serde_json::from_slice(frame).context("frame JSON")?;
    match t.method {
        None => {
            let id = t.id.ok_or_else(|| anyhow!("reply without id"))?;
            let result = match (t.result, t.error) {
                (_, Some(e)) => Err(e),
                (Some(r), None) => Ok(serde_json::from_str(r.get())?),
                (None, None) => bail!("reply {id} without result or error"),
            };
            Ok(Msg::Reply { id, result })
        }
        Some("buddy_txSent") => {
            let p = t.params.ok_or_else(|| anyhow!("buddy_txSent without params"))?;
            let mut s: TxSent = serde_json::from_str(p.get()).context("buddy_txSent")?;
            s.rx_wall = rx_wall;
            Ok(Msg::TxSent(s))
        }
        Some("buddy_subscription") => {
            let p = t.params.ok_or_else(|| anyhow!("notification without params"))?;
            let p: SubParams = serde_json::from_str(p.get()).context("notification params")?;
            let sub = p.subscription.to_string();
            if let Some(err) = p.error {
                return Ok(Msg::SubError { sub, err });
            }
            if p.result.is_none() {
                if let Some(b) = p.backfill {
                    return Ok(Msg::Progress { sub, fetched: b.fetched, total: b.total });
                }
            }
            let r = p.result.ok_or_else(|| anyhow!("notification without result"))?;
            let j: BlockJson = serde_json::from_str(r.get()).context("notification result")?;
            let hash = h256(j.hash)?;
            let raw = if j.kind == Some("accepted") { None } else { j.raw };
            let Some(raw_hex) = raw else {
                return Ok(Msg::Accepted { sub, a: Acc { height: j.height, hash, recv_ns: j.recv_ns, send_ns: j.send_ns, rx_wall } });
            };
            let parent = h256(j.parent_hash.ok_or_else(|| anyhow!("block {} without parentHash", j.height))?)?;
            let raw = hex::decode(raw_hex).with_context(|| format!("block {} raw hex", j.height))?;
            let status = match j.status {
                Some("seen") => Status::Seen,
                Some("accepted") => Status::Accepted,
                // v1 has no status: every block event is a block as verified, not yet final
                None => Status::Seen,
                s => bail!("block {}: status {s:?}", j.height),
            };
            let t1 = mono_ns();
            let block = decode_block(&raw).with_context(|| format!("block {} {hash}: raw does not decode", j.height))?;
            let t2 = mono_ns();
            ensure!(block.hash == hash, "block {}: keccak(header) {} != hash {hash}", j.height, block.hash);
            ensure!(block.header.number == j.height, "block {hash}: header number {} != height {}", block.header.number, j.height);
            ensure!(block.header.parent_hash == parent, "block {} {hash}: header parent {} != parentHash {parent}", j.height, block.header.parent_hash);
            let b = Blk {
                height: j.height,
                hash,
                parent,
                raw,
                block,
                status,
                backfill: j.backfill,
                recv_ns: j.recv_ns,
                send_ns: j.send_ns,
                rx_wall,
                rx_mono,
                parse_ns: t1.saturating_sub(rx_mono),
                decode_ns: t2 - t1,
            };
            Ok(Msg::Block { sub, b })
        }
        Some(m) => bail!("unknown method {m}"),
    }
}
