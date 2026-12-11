//! Raw blocks: a directory of recorded blocks (sae's `blocks/<n>.json.gz`), a node's RPC
//! (the block rebuilt from JSON and proven: header hash, tx root, extDataHash, round trip),
//! the networking buddy (protocol v0, final blocks only; crate `buddy`), or a blockpeer's
//! HTTP (proposervm containers by height), or a
//! container dump file (`block::Dump`: `[u64 LE height][u32 LE len][container]`, contiguous).

use alloy_primitives::{keccak256, Bytes, B256};
use anyhow::{anyhow, bail, ensure, Result};
use sae::header::{decode_block, encode_block, tx_root, CBlock, CHeader};
use sae::rpc::Rpc;
use serde_json::{json, Value};
use std::path::PathBuf;

pub enum Source {
    Dir(PathBuf),
    /// a node's RPC; the cell holds the last tip seen (eth_blockNumber)
    Rpc(Rpc, std::cell::Cell<u64>),
    Buddy(BuddySource),
    Blockpeer(BlockpeerSource),
    Dump(DumpSource),
}

/// A container: the proposervm wrapper stripped, the inner block decoded and checked
/// (header number, tx root).
fn decode_container(h: u64, raw: &[u8]) -> Result<CBlock> {
    let u = block::pvm::unwrap(&bytes::Bytes::copy_from_slice(raw)).map_err(|e| anyhow!("container {h}: {e}"))?;
    let b = decode_block(&u.inner)?;
    ensure!(b.header.number == h, "container {h} holds block {}", b.header.number);
    let txs: Vec<Bytes> = b.txs.iter().map(|t| Bytes(t.raw.clone())).collect();
    ensure!(tx_root(&txs) == b.header.tx_hash, "block {h}: transactions root mismatch");
    Ok(b)
}

/// A container dump file, mapped; the height -> offset index is built at open (one pass
/// over the length prefixes). Heights must be contiguous.
pub struct DumpSource {
    data: bytes::Bytes,
    first: u64,
    offs: Vec<(usize, usize)>,
}

impl DumpSource {
    pub fn open(path: &str) -> Result<DumpSource> {
        let f = std::fs::File::open(path).map_err(|e| anyhow!("{path}: {e}"))?;
        // SAFETY: the dump is immutable once written.
        let m = unsafe { memmap2::Mmap::map(&f)? };
        let data = bytes::Bytes::from_owner(m);
        let (mut pos, mut first, mut offs) = (0usize, None, Vec::new());
        while pos + 12 <= data.len() {
            let h = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            let n = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap()) as usize;
            ensure!(pos + 12 + n <= data.len(), "{path}: record {h} cut short");
            let f = *first.get_or_insert(h);
            ensure!(h == f + offs.len() as u64, "{path}: height {h} after {}", f + offs.len() as u64 - 1);
            offs.push((pos + 12, n));
            pos += 12 + n;
        }
        let first = first.ok_or_else(|| anyhow!("{path}: empty dump"))?;
        println!("DUMP {path}: blocks {first}..{}", first + offs.len() as u64 - 1);
        Ok(DumpSource { data, first, offs })
    }

    fn get(&self, n: u64) -> Result<Option<CBlock>> {
        let Some(&(o, len)) = n.checked_sub(self.first).and_then(|i| self.offs.get(i as usize)) else { return Ok(None) };
        decode_container(n, &self.data[o..o + len]).map(Some)
    }
}

/// Containers from a blockpeer's `/blocks?from=&count=&raw=1` (at most 1,000 a call, only
/// its verified chain), proposervm wrapper stripped (`block::pvm::unwrap`), the inner block
/// decoded; heights not served yet are None. The parent-hash chain is checked by the loop.
pub struct BlockpeerSource {
    url: String,
    agent: ureq::Agent,
    cache: std::cell::RefCell<std::collections::BTreeMap<u64, CBlock>>,
}

impl BlockpeerSource {
    pub fn new(url: &str) -> BlockpeerSource {
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(60)).build();
        BlockpeerSource { url: url.trim_end_matches('/').to_string(), agent, cache: Default::default() }
    }

    fn get(&self, n: u64) -> Result<Option<CBlock>> {
        if let Some(b) = self.cache.borrow_mut().remove(&n) {
            return Ok(Some(b));
        }
        let v: Value = self.agent.get(&format!("{}/blocks?from={n}&count=1000&raw=1", self.url)).call()?.into_json()?;
        let mut c = self.cache.borrow_mut();
        c.clear();
        for r in v.as_array().ok_or_else(|| anyhow!("blockpeer /blocks: {v}"))? {
            let h = r["height"].as_u64().ok_or_else(|| anyhow!("blockpeer row without height"))?;
            let raw: Bytes = r["raw"].as_str().ok_or_else(|| anyhow!("blockpeer row {h} without raw"))?.parse()?;
            let b = decode_container(h, &raw)?;
            ensure!(r["hash"].as_str().and_then(|x| x.parse::<B256>().ok()) == Some(b.hash), "blockpeer row {h}: hash differs from the decoded block");
            c.insert(h, b);
        }
        Ok(c.remove(&n))
    }
}

impl Source {
    /// Block n, or None when the source does not have it (yet).
    pub fn block(&self, n: u64) -> Result<Option<CBlock>> {
        match self {
            Source::Dir(d) => {
                let p = d.join(format!("{n}.json.gz"));
                if !p.exists() {
                    return Ok(None);
                }
                let v = sae::oracle::read_gz(p.to_str().unwrap())?;
                let raw: Bytes = v["raw"].as_str().ok_or_else(|| anyhow!("{}: no raw", p.display()))?.parse()?;
                let b = decode_block(&raw)?;
                ensure!(b.header.number == n, "block file {n} holds {}", b.header.number);
                Ok(Some(b))
            }
            Source::Rpc(rpc, tip) => {
                if n > tip.get() {
                    tip.set(sae::rpc::hex_u64(&rpc.call("eth_blockNumber", json!([]))?)?);
                    if n > tip.get() {
                        return Ok(None);
                    }
                }
                raw_block(rpc, n)
            }
            Source::Buddy(b) => Ok(b.get(n)?.map(|x| x.cblock())),
            Source::Blockpeer(b) => b.get(n),
            Source::Dump(d) => d.get(n),
        }
    }

    pub fn hash(&self, n: u64) -> Result<B256> {
        match self {
            Source::Dir(_) => Ok(self.block(n)?.ok_or_else(|| anyhow!("no block {n} for its hash"))?.hash),
            Source::Rpc(rpc, _) => {
                let b = rpc.call("eth_getBlockByNumber", json!([format!("{n:#x}"), false]))?;
                Ok(b["hash"].as_str().ok_or_else(|| anyhow!("no block {n}"))?.parse()?)
            }
            Source::Buddy(b) => Ok(b.get(n)?.ok_or_else(|| anyhow!("buddy has no final block {n} yet"))?.hash),
            Source::Blockpeer(_) | Source::Dump(_) => Ok(self.block(n)?.ok_or_else(|| anyhow!("no block {n} in the blockpeer or dump"))?.hash),
        }
    }

    /// The source's newest block (RPC: the last eth_blockNumber seen).
    pub fn tip(&self) -> Option<u64> {
        match self {
            Source::Rpc(_, t) => Some(t.get()),
            _ => None,
        }
    }

    pub fn rpc_url(url: &str) -> Source {
        Source::Rpc(Rpc::new(url), std::cell::Cell::new(0))
    }

    /// Buddy blocks: the buddy's recvNs stamp of block n, our wall clock when the client
    /// gave it to us as final (both CLOCK_REALTIME ns), and whether it came as backfill
    /// (a live frame = the block is at the tip).
    pub fn recv(&self, n: u64) -> Option<(u64, u64, bool)> {
        match self {
            Source::Buddy(b) => {
                let s = b.st.lock().unwrap();
                s.blocks.get(&n).map(|x| (x.recv_ns, s.final_ns.get(&n).copied().unwrap_or(0), x.backfill))
            }
            _ => None,
        }
    }

    pub fn rpc(&self) -> Option<&Rpc> {
        match self {
            Source::Rpc(r, _) => Some(r),
            Source::Dir(_) | Source::Buddy(_) | Source::Blockpeer(_) | Source::Dump(_) => None,
        }
    }
}

/// Final blocks from a buddy: one `buddy` client subscribed with backfill from the
/// lowest height asked for (a request below what is still held starts a new
/// subscription there). Every block is proven by the client (decode, hash, parent link).
pub struct BuddySource {
    url: String,
    /// Longest wait without any sign of life before the first final block.
    pub backfill_idle: std::time::Duration,
    st: std::sync::Mutex<BuddyState>,
}

struct BuddyState {
    client: Option<(buddy::Handle, std::sync::mpsc::Receiver<buddy::Event>)>,
    /// Lowest height still available without a new subscription.
    low: u64,
    /// A final block arrived on the current subscription.
    warm: bool,
    blocks: std::collections::BTreeMap<u64, std::sync::Arc<buddy::Blk>>,
    /// our wall clock (ns) when each held block came out of the client as final
    final_ns: std::collections::BTreeMap<u64, u64>,
}

impl BuddySource {
    pub fn new(url: &str) -> BuddySource {
        BuddySource { url: url.to_string(), backfill_idle: buddy::Config::new(url, None).backfill_idle, st: std::sync::Mutex::new(BuddyState { client: None, low: 0, warm: false, blocks: Default::default(), final_ns: Default::default() }) }
    }

    /// Final block n, or None when it has not arrived within 1 s. Until the first final
    /// block of a (new) subscription arrives (connect + backfill), it keeps waiting
    /// while the buddy shows life (connected, backfill progress, frames), up to
    /// `backfill_idle` without any sign; a dead buddy for that long is an error.
    pub fn get(&self, n: u64) -> Result<Option<std::sync::Arc<buddy::Blk>>> {
        let mut s = self.st.lock().unwrap();
        if s.client.is_none() || n < s.low {
            if let Some((h, _)) = s.client.take() {
                h.stop();
            }
            s.client = Some(buddy::start(buddy::Config::new(&self.url, Some(n))));
            s.low = n;
            s.blocks.clear();
            s.warm = false;
        }
        let mut alive = std::time::Instant::now();
        loop {
            if let Some(b) = s.blocks.get(&n) {
                return Ok(Some(b.clone()));
            }
            let ev = match s.client.as_ref().unwrap().1.recv_timeout(std::time::Duration::from_secs(1)) {
                Ok(e) => e,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) if s.warm => return Ok(None),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    ensure!(alive.elapsed() < self.backfill_idle, "buddy {}: no final block and no sign of life for {:?}", self.url, self.backfill_idle);
                    continue;
                }
                Err(e) => bail!("buddy client ended: {e}"),
            };
            if !matches!(ev, buddy::Event::Disconnected(_)) {
                alive = std::time::Instant::now();
            } else if !s.warm {
                // a refused connect repeats every retry: that is no sign of life
                ensure!(alive.elapsed() < self.backfill_idle, "buddy {}: no final block and no sign of life for {:?}", self.url, self.backfill_idle);
            }
            match ev {
                buddy::Event::Final(b) => {
                    s.warm = true;
                    s.final_ns.insert(b.height, buddy::clock::wall_ns());
                    s.blocks.insert(b.height, b);
                    // keep 256 below the asked height (the gas clock seed peeks back 64)
                    while s.blocks.first_key_value().is_some_and(|(h, _)| *h + 256 < n) {
                        if let Some((h, _)) = s.blocks.pop_first() {
                            s.final_ns.remove(&h);
                        }
                        s.low = s.blocks.first_key_value().map_or(n, |(h, _)| *h);
                    }
                }
                buddy::Event::Fatal(e) => bail!("buddy: {e}"),
                _ => {}
            }
        }
    }
}

/// Block n from debug_getRawBlock (the node's own block RLP: decoded, its tx root checked;
/// the parent-hash chain from the snapshot's block X is checked by the loop). Falls back to
/// the JSON rebuild when the node does not serve the debug API.
fn raw_block(rpc: &Rpc, n: u64) -> Result<Option<CBlock>> {
    match rpc.call("debug_getRawBlock", json!([format!("{n:#x}")])) {
        Ok(v) => {
            let raw: Bytes = v.as_str().ok_or_else(|| anyhow!("debug_getRawBlock {n}: {v}"))?.parse()?;
            let b = decode_block(&raw)?;
            ensure!(b.header.number == n, "debug_getRawBlock {n} returned block {}", b.header.number);
            let txs: Vec<Bytes> = b.txs.iter().map(|t| Bytes(t.raw.clone())).collect();
            ensure!(tx_root(&txs) == b.header.tx_hash, "block {n}: transactions root mismatch");
            Ok(Some(b))
        }
        Err(e) if e.to_string().contains("does not exist") || e.to_string().contains("not available") => rpc_block(rpc, n),
        Err(e) => Err(e),
    }
}

/// Rebuilds block n from RPC JSON (as sae's `blocks` recorder does) and proves it.
fn rpc_block(rpc: &Rpc, n: u64) -> Result<Option<CBlock>> {
    let b = rpc.call("eth_getBlockByNumber", json!([format!("{n:#x}"), false]))?;
    if b.is_null() {
        return Ok(None);
    }
    let h = CHeader::from_json(&b)?;
    let hash: B256 = b["hash"].as_str().ok_or_else(|| anyhow!("no hash"))?.parse()?;
    ensure!(h.hash() == hash, "block {n}: rebuilt header hash {} != {hash}", h.hash());
    let hashes: Vec<B256> = b["transactions"].as_array().ok_or_else(|| anyhow!("no txs"))?.iter().map(|t| t.as_str().unwrap_or_default().parse()).collect::<Result<_, _>>()?;
    let mut raws = Vec::with_capacity(hashes.len());
    for chunk in hashes.chunks(50) {
        let reqs: Vec<(&str, Value)> = chunk.iter().map(|t| ("eth_getRawTransactionByHash", json!([t]))).collect();
        for (t, r) in chunk.iter().zip(rpc.batch(&reqs)?) {
            let raw: Bytes = r.as_str().ok_or_else(|| anyhow!("raw tx {t}: {r}"))?.parse()?;
            ensure!(keccak256(&raw) == *t, "raw tx hash mismatch {t}");
            raws.push(raw);
        }
    }
    ensure!(tx_root(&raws) == h.tx_hash, "block {n}: transactions root mismatch");
    let ext: Bytes = b["blockExtraData"].as_str().unwrap_or("0x").parse()?;
    let ext_hash = if ext.is_empty() { keccak256([0x80u8]) } else { keccak256(alloy_rlp::encode(&ext)) };
    ensure!(ext_hash == h.ext_data_hash, "block {n}: extDataHash mismatch");
    let blk = decode_block(&encode_block(&h, &raws, 0, &ext))?;
    ensure!(blk.hash == hash && blk.txs.len() == raws.len(), "block {n}: raw block does not round-trip");
    Ok(Some(blk))
}
