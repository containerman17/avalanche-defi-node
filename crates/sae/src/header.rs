//! The C-Chain header and block as the chain encodes them (coreth
//! plugin/evm/customtypes gen_header_serializable_rlp.go and block_ext.go,
//! avalanchego v1.15.3): the 15 geth fields, ExtDataHash, then an optional
//! tail written through its last present field. The block body is
//! `[header, txs, uncles, version, extData]`.

use alloy_primitives::{keccak256, Address, Bloom, Bytes, B256, B64, U256};
use alloy_rlp::{Decodable, Encodable, Header as RlpHeader};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CHeader {
    pub parent_hash: B256,
    pub uncle_hash: B256,
    pub coinbase: Address,
    pub root: B256,
    pub tx_hash: B256,
    pub receipt_hash: B256,
    pub bloom: Bloom,
    pub difficulty: U256,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub time: u64,
    pub extra: Bytes,
    pub mix_digest: B256,
    pub nonce: B64,
    pub ext_data_hash: B256,
    pub base_fee: Option<U256>,
    pub ext_data_gas_used: Option<U256>,
    pub block_gas_cost: Option<U256>,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub parent_beacon_root: Option<B256>,
    pub time_milliseconds: Option<u64>,
    pub min_delay_excess: Option<u64>,
    pub target_exponent: Option<u64>,
    pub min_price_exponent: Option<u64>,
    pub settled_height: Option<u64>,
    pub settled_gas_unix: Option<u64>,
    pub settled_gas_numerator: Option<u64>,
    pub settled_excess: Option<u64>,
}

fn enc<T: Encodable>(v: &T) -> Vec<u8> {
    let mut b = Vec::new();
    v.encode(&mut b);
    b
}

fn opt<T: Decodable>(p: &mut &[u8]) -> Result<Option<T>> {
    if p.is_empty() {
        Ok(None)
    } else {
        Ok(Some(T::decode(p).map_err(|e| anyhow!("{e}"))?))
    }
}

fn list(p: &mut &[u8]) -> Result<RlpHeader> {
    let h = RlpHeader::decode(p).map_err(|e| anyhow!("{e}"))?;
    ensure!(h.list, "expected an RLP list");
    Ok(h)
}

fn d<T: Decodable>(p: &mut &[u8]) -> Result<T> {
    T::decode(p).map_err(|e| anyhow!("{e}"))
}

impl CHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(700);
        self.parent_hash.encode(&mut body);
        self.uncle_hash.encode(&mut body);
        self.coinbase.encode(&mut body);
        self.root.encode(&mut body);
        self.tx_hash.encode(&mut body);
        self.receipt_hash.encode(&mut body);
        self.bloom.encode(&mut body);
        self.difficulty.encode(&mut body);
        self.number.encode(&mut body);
        self.gas_limit.encode(&mut body);
        self.gas_used.encode(&mut body);
        self.time.encode(&mut body);
        self.extra.encode(&mut body);
        self.mix_digest.encode(&mut body);
        self.nonce.encode(&mut body);
        self.ext_data_hash.encode(&mut body);
        // A nil field in front of a present one is written as the empty
        // string 0x80 (the generated encoder does the same).
        let tail: [Option<Vec<u8>>; 14] = [
            self.base_fee.map(|v| enc(&v)),
            self.ext_data_gas_used.map(|v| enc(&v)),
            self.block_gas_cost.map(|v| enc(&v)),
            self.blob_gas_used.map(|v| enc(&v)),
            self.excess_blob_gas.map(|v| enc(&v)),
            self.parent_beacon_root.map(|v| enc(&v)),
            self.time_milliseconds.map(|v| enc(&v)),
            self.min_delay_excess.map(|v| enc(&v)),
            self.target_exponent.map(|v| enc(&v)),
            self.min_price_exponent.map(|v| enc(&v)),
            self.settled_height.map(|v| enc(&v)),
            self.settled_gas_unix.map(|v| enc(&v)),
            self.settled_gas_numerator.map(|v| enc(&v)),
            self.settled_excess.map(|v| enc(&v)),
        ];
        let last = tail.iter().rposition(Option::is_some).map_or(0, |i| i + 1);
        for t in tail.iter().take(last) {
            match t {
                Some(b) => body.extend_from_slice(b),
                None => body.push(0x80),
            }
        }
        let mut out = Vec::with_capacity(body.len() + 3);
        RlpHeader { list: true, payload_length: body.len() }.encode(&mut out);
        out.extend_from_slice(&body);
        out
    }

    pub fn hash(&self) -> B256 {
        keccak256(self.encode())
    }

    pub fn decode(rlp: &[u8]) -> Result<CHeader> {
        let mut p = rlp;
        let h = list(&mut p)?;
        ensure!(h.payload_length == p.len(), "header RLP has trailing bytes");
        let mut hd = CHeader {
            parent_hash: d(&mut p)?,
            uncle_hash: d(&mut p)?,
            coinbase: d(&mut p)?,
            root: d(&mut p)?,
            tx_hash: d(&mut p)?,
            receipt_hash: d(&mut p)?,
            bloom: d(&mut p)?,
            difficulty: d(&mut p)?,
            number: d(&mut p)?,
            gas_limit: d(&mut p)?,
            gas_used: d(&mut p)?,
            time: d(&mut p)?,
            extra: d(&mut p)?,
            mix_digest: d(&mut p)?,
            nonce: d(&mut p)?,
            ext_data_hash: d(&mut p)?,
            ..Default::default()
        };
        hd.base_fee = opt(&mut p)?;
        hd.ext_data_gas_used = opt(&mut p)?;
        hd.block_gas_cost = opt(&mut p)?;
        hd.blob_gas_used = opt(&mut p)?;
        hd.excess_blob_gas = opt(&mut p)?;
        hd.parent_beacon_root = opt(&mut p)?;
        hd.time_milliseconds = opt(&mut p)?;
        hd.min_delay_excess = opt(&mut p)?;
        hd.target_exponent = opt(&mut p)?;
        hd.min_price_exponent = opt(&mut p)?;
        hd.settled_height = opt(&mut p)?;
        hd.settled_gas_unix = opt(&mut p)?;
        hd.settled_gas_numerator = opt(&mut p)?;
        hd.settled_excess = opt(&mut p)?;
        ensure!(p.is_empty(), "header RLP: {} unknown trailing bytes", p.len());
        Ok(hd)
    }

    /// From an eth_getBlockByNumber object (coreth / SAE RPC field names).
    pub fn from_json(b: &Value) -> Result<CHeader> {
        Ok(CHeader {
            parent_hash: j(b, "parentHash")?,
            uncle_hash: j(b, "sha3Uncles")?,
            coinbase: j(b, "miner")?,
            root: j(b, "stateRoot")?,
            tx_hash: j(b, "transactionsRoot")?,
            receipt_hash: j(b, "receiptsRoot")?,
            bloom: j(b, "logsBloom")?,
            difficulty: j(b, "difficulty")?,
            number: ju64(b, "number")?.context("number")?,
            gas_limit: ju64(b, "gasLimit")?.context("gasLimit")?,
            gas_used: ju64(b, "gasUsed")?.context("gasUsed")?,
            time: ju64(b, "timestamp")?.context("timestamp")?,
            extra: j(b, "extraData")?,
            mix_digest: j(b, "mixHash")?,
            nonce: j(b, "nonce")?,
            ext_data_hash: j(b, "extDataHash")?,
            base_fee: jopt(b, "baseFeePerGas")?,
            ext_data_gas_used: jopt(b, "extDataGasUsed")?,
            block_gas_cost: jopt(b, "blockGasCost")?,
            blob_gas_used: ju64(b, "blobGasUsed")?,
            excess_blob_gas: ju64(b, "excessBlobGas")?,
            parent_beacon_root: jopt(b, "parentBeaconBlockRoot")?,
            time_milliseconds: ju64(b, "timestampMilliseconds")?,
            min_delay_excess: ju64(b, "minDelayExcess")?,
            target_exponent: ju64(b, "targetExponent")?,
            min_price_exponent: ju64(b, "minPriceExponent")?,
            settled_height: ju64(b, "settledHeight")?,
            settled_gas_unix: ju64(b, "settledGasUnix")?,
            settled_gas_numerator: ju64(b, "settledGasNumerator")?,
            settled_excess: ju64(b, "settledExcess")?,
        })
    }

    /// The header as the copied executor sees it (geth fields plus the base
    /// fee it runs with). `base_fee` is the executing base fee from the gas
    /// clock, not the header's worst-case bound.
    pub fn exec_header(&self, base_fee: u64) -> block::Header {
        block::Header {
            parent_hash: self.parent_hash,
            uncle_hash: self.uncle_hash,
            coinbase: self.coinbase,
            root: self.root,
            tx_hash: self.tx_hash,
            receipt_hash: self.receipt_hash,
            bloom: self.bloom,
            difficulty: self.difficulty,
            number: self.number,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            time: self.time,
            extra: self.extra.clone(),
            mix_digest: self.mix_digest,
            nonce: self.nonce,
            base_fee: Some(U256::from(base_fee)),
            block_gas_cost: self.block_gas_cost,
            blob_gas_used: self.blob_gas_used,
            excess_blob_gas: self.excess_blob_gas,
            parent_beacon_root: self.parent_beacon_root,
            time_milliseconds: self.time_milliseconds,
            min_delay_excess: self.min_delay_excess,
        }
    }

    /// cchain hooks.BlockTime: seconds plus the sub-second milliseconds.
    pub fn block_time(&self) -> (u64, u64) {
        let ms = self.time_milliseconds.unwrap_or(0) % 1000;
        (self.time, ms * 1_000_000)
    }

    /// The settlement marker (hook.Settled); all-zero = a synchronous block.
    pub fn settled(&self) -> Settled {
        Settled {
            height: self.settled_height.unwrap_or(0),
            gas_unix: self.settled_gas_unix.unwrap_or(0),
            gas_numerator: self.settled_gas_numerator.unwrap_or(0),
            excess: self.settled_excess.unwrap_or(0),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Settled {
    pub height: u64,
    pub gas_unix: u64,
    pub gas_numerator: u64,
    pub excess: u64,
}

impl Settled {
    pub fn is_synchronous(&self) -> bool {
        *self == Settled::default()
    }
}

fn field<'a>(b: &'a Value, k: &str) -> Result<&'a str> {
    b.get(k).and_then(Value::as_str).ok_or_else(|| anyhow!("block json: no {k}"))
}

fn j<T: std::str::FromStr>(b: &Value, k: &str) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    field(b, k)?.parse().map_err(|e| anyhow!("{k}: {e}"))
}

fn jopt<T: std::str::FromStr>(b: &Value, k: &str) -> Result<Option<T>>
where
    T::Err: std::fmt::Display,
{
    match b.get(k).and_then(Value::as_str) {
        None => Ok(None),
        Some(s) => Ok(Some(s.parse().map_err(|e| anyhow!("{k}: {e}"))?)),
    }
}

pub fn ju64(b: &Value, k: &str) -> Result<Option<u64>> {
    match b.get(k).and_then(Value::as_str) {
        None => Ok(None),
        Some(s) => Ok(Some(u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| anyhow!("{k}: {e}"))?)),
    }
}

/// The inner block bytes (what the chain stores and gossips inside the
/// proposervm wrapper): `[header, txs, uncles, version, extData]`. `txs` are
/// the tx envelopes (eth_getRawTransactionByHash): a legacy tx is its RLP
/// list, a typed tx goes in as an RLP string.
pub fn encode_block(h: &CHeader, txs: &[Bytes], version: u32, ext_data: &[u8]) -> Vec<u8> {
    let mut body = h.encode();
    let mut tl = Vec::new();
    for t in txs {
        if t.first().is_some_and(|b| *b >= 0xc0) {
            tl.extend_from_slice(t);
        } else {
            t.encode(&mut tl);
        }
    }
    RlpHeader { list: true, payload_length: tl.len() }.encode(&mut body);
    body.extend_from_slice(&tl);
    body.push(0xc0); // no uncles
    version.encode(&mut body);
    Bytes::copy_from_slice(ext_data).encode(&mut body);
    let mut out = Vec::with_capacity(body.len() + 4);
    RlpHeader { list: true, payload_length: body.len() }.encode(&mut out);
    out.extend_from_slice(&body);
    out
}

/// A decoded inner block.
pub struct CBlock {
    pub header: CHeader,
    pub hash: B256,
    pub txs: Vec<block::Tx>,
    pub version: u32,
    pub ext_data: Bytes,
}

/// The header of an inner block and its hash only: no tx decode, no sender
/// recovery (decode_block recovers every sender, about 45 us per tx).
pub fn decode_head(raw: &[u8]) -> Result<(CHeader, B256)> {
    let mut p = raw;
    let h = list(&mut p)?;
    ensure!(h.payload_length == p.len(), "block RLP has trailing bytes");
    let start = p;
    let hh = list(&mut p)?;
    let header_rlp = &start[..hh.length() + hh.payload_length];
    Ok((CHeader::decode(header_rlp).context("header")?, keccak256(header_rlp)))
}

pub fn decode_block(raw: &[u8]) -> Result<CBlock> {
    let raw = bytes::Bytes::copy_from_slice(raw);
    let mut p = &raw[..];
    let h = list(&mut p)?;
    ensure!(h.payload_length == p.len(), "block RLP has trailing bytes");
    let start = p;
    let hh = list(&mut p)?;
    let hlen = hh.length() + hh.payload_length;
    let header_rlp = &start[..hlen];
    let header = CHeader::decode(header_rlp).context("header")?;
    let hash = keccak256(header_rlp);
    p = &start[hlen..];
    let th = list(&mut p)?;
    let (mut q, rest) = p.split_at(th.payload_length);
    p = rest;
    let mut txs = Vec::new();
    while !q.is_empty() {
        let s = q;
        let ih = RlpHeader::decode(&mut q).map_err(|e| anyhow!("{e}"))?;
        let total = ih.length() + ih.payload_length;
        let env = if ih.list { &s[..total] } else { &s[ih.length()..total] };
        q = &s[total..];
        let mut t = block::eth::decode_tx(raw.slice_ref(env)).map_err(|e| anyhow!("tx: {e}"))?;
        t.sender = block::recover(&t);
        ensure!(t.sender.is_some(), "tx {} sender does not recover", t.hash);
        txs.push(t);
    }
    let uh = list(&mut p)?;
    if uh.payload_length != 0 {
        bail!("block has uncles");
    }
    p = &p[uh.payload_length..];
    let version: u32 = d(&mut p)?;
    let ext_data: Bytes = d(&mut p)?;
    ensure!(p.is_empty(), "block RLP: {} bytes after extData", p.len());
    Ok(CBlock { header, hash, txs, version, ext_data })
}

/// The transactions trie root over the tx envelopes (DeriveSha).
pub fn tx_root(txs: &[Bytes]) -> B256 {
    if txs.is_empty() {
        return alloy_trie::EMPTY_ROOT_HASH;
    }
    alloy_trie::root::ordered_trie_root_with_encoder(txs, |t, buf| buf.extend_from_slice(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fuji 0x3ad7a8e (eth_getBlockByNumber, 2026-11-27): the JSON rebuilds to
    /// RLP whose keccak is the block hash, and the RLP decodes back.
    #[test]
    fn fuji_header_hash() {
        let v: Value = serde_json::from_str(include_str!("../testdata/fuji_3ad7a8e.json")).unwrap();
        let h = CHeader::from_json(&v).unwrap();
        let want: B256 = v["hash"].as_str().unwrap().parse().unwrap();
        assert_eq!(h.hash(), want);
        assert_eq!(CHeader::decode(&h.encode()).unwrap(), h);
        assert_eq!(h.settled().height, 0x3ad7a89);
    }

    /// decode_head gives the same header and hash as decode_block, and the
    /// same trailing-bytes check.
    #[test]
    fn head_matches_block() {
        let v: Value = serde_json::from_str(include_str!("../testdata/fuji_3ad7a8e.json")).unwrap();
        let h = CHeader::from_json(&v).unwrap();
        let raw = encode_block(&h, &[], 0, &[]);
        let full = decode_block(&raw).unwrap();
        let (hh, hash) = decode_head(&raw).unwrap();
        assert_eq!(hh, full.header);
        assert_eq!(hash, full.hash);
        assert_eq!(hash, h.hash());
        let mut bad = raw.clone();
        bad.push(0);
        assert!(decode_head(&bad).is_err() && decode_block(&bad).is_err());
    }
}
