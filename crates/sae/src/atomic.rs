//! Atomic (cross-chain) transactions in the block's extData, as SAE
//! end-of-block operations (vms/saevm/cchain/tx, avalanchego v1.15.3). The
//! codec walk also keeps each tx's codec size and signature count for the
//! op gas (tx.go:174-197) and builds the ops (import.go:206-225,
//! export.go:209-232) applied by hook.Op.ApplyTo (hook/hook.go:186-213).

use alloy_primitives::{Address, B256, U256};
use anyhow::{bail, Result};
use std::collections::BTreeMap;

/// The AVAX asset ID per network (measured 2026-11-27 with
/// `avm.getAssetDescription {"assetID":"AVAX"}` on each X-Chain).
pub const AVAX_ASSET_MAINNET: &str = "FvwEAhmxKfeiG8SnEvq42hc6whRyY3EFYAvebMqDNDGCgxN5Z";
pub const AVAX_ASSET_FUJI: &str = "U8iRqJoiJm8xZHAacmvYyZVwqQx6uDNtQeP3CQ6fcgQk3JqnK";
/// X2CRate: 1 nAVAX = 1e9 wei.
pub const X2C: u64 = 1_000_000_000;
const INTRINSIC_GAS: u64 = 10_000;
const GAS_PER_BYTE: u64 = 1;
/// secp256k1fx.CostPerSignature.
const GAS_PER_SIG: u64 = 1_000;

pub fn avax_asset(net: crate::net::Net) -> B256 {
    let id = match net {
        crate::net::Net::Mainnet => AVAX_ASSET_MAINNET,
        crate::net::Net::Fuji => AVAX_ASSET_FUJI,
    };
    let raw = bs58::decode(id).into_vec().expect("asset id");
    B256::from_slice(&raw[..32])
}

#[derive(Debug, Clone)]
pub enum Kind {
    /// (address, amount in nAVAX, assetID)
    Import(Vec<(Address, u64, B256)>),
    /// (address, amount in nAVAX, assetID, nonce)
    Export(Vec<(Address, u64, B256, u64)>),
}

#[derive(Debug, Clone)]
pub struct AtomicTx {
    pub kind: Kind,
    /// c.Size(codecVersion, &unsigned): codec version (2) + type id (4) + body.
    pub unsigned_size: u64,
    pub num_sigs: u64,
}

impl AtomicTx {
    /// tx.GasUsed: 10,000 + size * 1 + sigs * 1,000.
    pub fn gas(&self) -> u64 {
        INTRINSIC_GAS + self.unsigned_size * GAS_PER_BYTE + self.num_sigs * GAS_PER_SIG
    }
}

struct Cur<'a> {
    all: &'a [u8],
    pos: usize,
}
impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.all.len() - self.pos < n {
            bail!("atomic tx: truncated ({} bytes left, {n} wanted)", self.all.len() - self.pos);
        }
        let s = &self.all[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn id(&mut self) -> Result<B256> {
        Ok(B256::from_slice(self.take(32)?))
    }
    fn addr(&mut self) -> Result<Address> {
        Ok(Address::from_slice(self.take(20)?))
    }
}

/// tx.FromBlock: the extData is `[]*Tx` under codec version 0.
pub fn decode(ext: &[u8]) -> Result<Vec<AtomicTx>> {
    if ext.is_empty() {
        return Ok(vec![]);
    }
    let mut c = Cur { all: ext, pos: 0 };
    let ver = c.u16()?;
    if ver != 0 {
        bail!("atomic txs: codec version {ver}");
    }
    let n = c.u32()?;
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let start = c.pos;
        let kind = c.u32()?;
        let _network = c.u32()?;
        let _blockchain = c.id()?;
        let _chain = c.id()?;
        let mut num_sigs = 0u64;
        let k = match kind {
            0 => {
                let ni = c.u32()?;
                for _ in 0..ni {
                    let _txid = c.id()?;
                    let _idx = c.u32()?;
                    let _asset = c.id()?;
                    let t = c.u32()?;
                    if t != 5 {
                        bail!("atomic import: input type {t}");
                    }
                    let _amt = c.u64()?;
                    let nsig = c.u32()?;
                    c.take(4 * nsig as usize)?;
                    num_sigs += nsig as u64;
                }
                let no = c.u32()?;
                let mut outs = Vec::with_capacity(no as usize);
                for _ in 0..no {
                    outs.push((c.addr()?, c.u64()?, c.id()?));
                }
                Kind::Import(outs)
            }
            1 => {
                let ni = c.u32()?;
                let mut ins = Vec::with_capacity(ni as usize);
                for _ in 0..ni {
                    ins.push((c.addr()?, c.u64()?, c.id()?, c.u64()?));
                }
                num_sigs = ni as u64;
                let no = c.u32()?;
                for _ in 0..no {
                    let _asset = c.id()?;
                    let t = c.u32()?;
                    if t != 7 {
                        bail!("atomic export: output type {t}");
                    }
                    let _amt = c.u64()?;
                    let _locktime = c.u64()?;
                    let _threshold = c.u32()?;
                    let na = c.u32()?;
                    c.take(20 * na as usize)?;
                }
                Kind::Export(ins)
            }
            k => bail!("atomic tx type {k}"),
        };
        let unsigned_size = 2 + (c.pos - start) as u64;
        // Creds []verify.Verifiable: secp256k1fx.Credential = [][65]byte.
        let nc = c.u32()?;
        for _ in 0..nc {
            let t = c.u32()?;
            if t != 9 {
                bail!("atomic cred type {t}");
            }
            let ns = c.u32()?;
            c.take(65 * ns as usize)?;
        }
        out.push(AtomicTx { kind: k, unsigned_size, num_sigs });
    }
    if c.pos != ext.len() {
        bail!("atomic txs: {} trailing bytes", ext.len() - c.pos);
    }
    Ok(out)
}

/// hook.Op without the gas fee cap: per-address burns (amount, the nonce the
/// tx names) and mints, in wei. BTreeMap only for a stable order; ApplyTo's
/// map order does not matter (burns then mints, each address once).
#[derive(Debug, Default, Clone)]
pub struct Op {
    pub gas: u64,
    pub burn: BTreeMap<Address, (U256, u64)>,
    pub mint: BTreeMap<Address, U256>,
}

/// AsOp for each tx. A non-AVAX asset would go through the multicoin path
/// (FinishExecutingBlock TransferNonAVAX), which this port does not have:
/// a hard error.
pub fn ops(txs: &[AtomicTx], avax: B256) -> Result<Vec<Op>> {
    let mut out = Vec::new();
    for t in txs {
        let mut op = Op { gas: t.gas(), ..Default::default() };
        match &t.kind {
            Kind::Import(outs) => {
                for (a, amt, asset) in outs {
                    if *asset != avax {
                        bail!("import of non-AVAX asset {asset} to {a}: multicoin not implemented");
                    }
                    *op.mint.entry(*a).or_default() += U256::from(*amt) * U256::from(X2C);
                }
            }
            Kind::Export(ins) => {
                for (a, amt, asset, nonce) in ins {
                    if *asset != avax {
                        bail!("export of non-AVAX asset {asset} from {a}: multicoin not implemented");
                    }
                    let e = op.burn.entry(*a).or_insert((U256::ZERO, *nonce));
                    if e.1 != *nonce {
                        bail!("export: address {a} has nonces {} and {nonce}", e.1);
                    }
                    e.0 += U256::from(*amt) * U256::from(X2C);
                }
            }
        }
        out.push(op);
    }
    Ok(out)
}
