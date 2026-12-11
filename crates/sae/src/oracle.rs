//! The execution oracle's records and the exact comparison.
//!
//! Per block two files under `Net::dir`:
//! - blocks/<n>.json.gz: the inner block bytes rebuilt from RPC JSON
//!   (`raw`, proven: keccak(header) = hash, tx hashes, tx root, extDataHash)
//!   and the RPC receipts.
//! - state/<n>.json.gz: `pre` (every key the execution reads, as of block
//!   n-1) and `post` (the chain's values after block n for the keys the
//!   oracle knows: mainnet = the diffMode trace merged + the atomic-op
//!   accounts from eth_get* at n; Fuji = eth_get* at n for every key the
//!   execution read or wrote).

use crate::state::{Acct, Db, MapBase, Prestate};
use alloy_primitives::{Address, Bytes, B256, U256};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

#[derive(Default, Clone, Debug)]
pub struct Post {
    pub accounts: BTreeMap<Address, Acct>,
    /// Accounts the chain deleted (SELFDESTRUCT in the diffMode trace):
    /// every slot not in `storage` is zero after the block.
    pub deleted: BTreeSet<Address>,
    pub storage: BTreeMap<(Address, U256), U256>,
}

pub fn read_gz(path: &str) -> Result<Value> {
    let f = std::fs::File::open(path).with_context(|| path.to_string())?;
    let mut s = String::new();
    flate2::read::GzDecoder::new(f).read_to_string(&mut s).with_context(|| path.to_string())?;
    Ok(serde_json::from_str(&s)?)
}

pub fn write_gz(path: &str, v: &Value) -> Result<()> {
    let tmp = format!("{path}.tmp");
    let f = std::fs::File::create(&tmp)?;
    let mut e = flate2::write::GzEncoder::new(f, flate2::Compression::default());
    e.write_all(v.to_string().as_bytes())?;
    e.finish()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn hu(s: &str) -> Result<U256> {
    U256::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| anyhow!("{s}: {e}"))
}

fn hex_u256(v: U256) -> String {
    format!("{v:#x}")
}

fn acct_json(a: &Acct) -> Value {
    json!({"balance": hex_u256(a.balance), "nonce": a.nonce, "code": a.code.to_string()})
}

fn acct_from(v: &Value) -> Result<Acct> {
    Ok(Acct {
        balance: v.get("balance").and_then(Value::as_str).map(hu).transpose()?.unwrap_or_default(),
        nonce: match v.get("nonce") {
            None => 0,
            Some(Value::Number(n)) => n.as_u64().ok_or_else(|| anyhow!("nonce"))?,
            Some(Value::String(s)) => u64::from_str_radix(s.trim_start_matches("0x"), 16)?,
            Some(x) => bail!("nonce {x}"),
        },
        code: v.get("code").and_then(Value::as_str).map(|s| s.parse::<Bytes>()).transpose().map_err(|e| anyhow!("code: {e}"))?.unwrap_or_default(),
    })
}

fn storage_json(st: &BTreeMap<(Address, U256), U256>) -> Value {
    let mut m: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for ((a, k), v) in st {
        m.entry(a.to_string()).or_default().insert(format!("{:#066x}", k), Value::String(format!("{:#066x}", v)));
    }
    serde_json::to_value(m).unwrap()
}

fn storage_from(v: &Value, out: &mut BTreeMap<(Address, U256), U256>) -> Result<()> {
    if let Some(m) = v.as_object() {
        for (a, slots) in m {
            let a: Address = a.parse()?;
            for (k, x) in slots.as_object().ok_or_else(|| anyhow!("storage of {a}"))? {
                out.insert((a, crate::state::mask(hu(k)?)), hu(x.as_str().ok_or_else(|| anyhow!("slot value"))?)?);
            }
        }
    }
    Ok(())
}

pub fn prestate_json(p: &Prestate) -> Value {
    json!({
        "accounts": p.accounts.iter().map(|(a, x)| (a.to_string(), acct_json(x))).collect::<Map<_, _>>(),
        "storage": storage_json(&p.storage),
        "block_hashes": p.block_hashes.iter().map(|(n, h)| (n.to_string(), Value::String(h.to_string()))).collect::<Map<_, _>>(),
    })
}

pub fn prestate_from(v: &Value) -> Result<Prestate> {
    let mut p = Prestate::default();
    if let Some(m) = v["accounts"].as_object() {
        for (a, x) in m {
            p.accounts.insert(a.parse()?, acct_from(x)?);
        }
    }
    storage_from(&v["storage"], &mut p.storage)?;
    if let Some(m) = v["block_hashes"].as_object() {
        for (n, h) in m {
            p.block_hashes.insert(n.parse()?, h.as_str().ok_or_else(|| anyhow!("hash"))?.parse()?);
        }
    }
    Ok(p)
}

pub fn post_json(p: &Post) -> Value {
    json!({
        "accounts": p.accounts.iter().map(|(a, x)| (a.to_string(), acct_json(x))).collect::<Map<_, _>>(),
        "deleted": p.deleted.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        "storage": storage_json(&p.storage),
    })
}

pub fn post_from(v: &Value) -> Result<Post> {
    let mut p = Post::default();
    if let Some(m) = v["accounts"].as_object() {
        for (a, x) in m {
            p.accounts.insert(a.parse()?, acct_from(x)?);
        }
    }
    if let Some(d) = v["deleted"].as_array() {
        for a in d {
            p.deleted.insert(a.as_str().ok_or_else(|| anyhow!("deleted"))?.parse()?);
        }
    }
    storage_from(&v["storage"], &mut p.storage)?;
    Ok(p)
}

/// The block prestate from a prestateTracer (non-diff) block trace: per
/// account and per slot, the first tx that touches it saw the pre-block value.
/// `creates` maps a contract-creation tx hash to the address it creates. The
/// tracer reads that account in CaptureStart, after createCommon has run
/// CreateAccount and SetNonce(1) (libevm core/vm/evm.go:475-488), and
/// CaptureEnd keeps it because it now "exists" (prestate.go:121-133): its
/// traced nonce is one too high. A create that collides fails at
/// evm.go:459, before CaptureStart, so the real nonce was traced - 1.
pub fn merge_prestate(trace: &Value, creates: &BTreeMap<B256, Address>) -> Result<Prestate> {
    let mut p = Prestate::default();
    for t in trace.as_array().ok_or_else(|| anyhow!("prestate trace: not an array"))? {
        let r = t.get("result").ok_or_else(|| anyhow!("prestate trace: no result in {}", t.to_string().chars().take(200).collect::<String>()))?;
        let created = match t.get("txHash").and_then(Value::as_str) {
            Some(h) => creates.get(&h.parse::<B256>()?).copied(),
            None => None,
        };
        for (a, x) in r.as_object().ok_or_else(|| anyhow!("prestate result"))? {
            let a: Address = a.parse()?;
            let mut acct = acct_from(x)?;
            if created == Some(a) && !p.accounts.contains_key(&a) {
                if acct.nonce == 0 || !acct.code.is_empty() {
                    bail!("prestate trace: created account {a} has nonce {} and {} code bytes", acct.nonce, acct.code.len());
                }
                acct.nonce -= 1;
            }
            p.accounts.entry(a).or_insert(acct);
            if let Some(st) = x.get("storage").and_then(Value::as_object) {
                for (k, v) in st {
                    let k = crate::state::mask(hu(k)?);
                    let v = hu(v.as_str().ok_or_else(|| anyhow!("slot"))?)?;
                    p.storage.entry((a, k)).or_insert(v);
                }
            }
        }
    }
    Ok(p)
}

/// The chain's post-block values from a diffMode block trace, applied tx by
/// tx over the block prestate (libevm eth/tracers/native/prestate.go
/// CaptureTxEnd: `post` holds only modified fields, a slot set to zero is in
/// `pre` and absent from `post`, a SELFDESTRUCTed account is in `pre` only).
pub fn merge_diff(pre: &Prestate, trace: &Value) -> Result<Post> {
    let mut cur: BTreeMap<Address, Acct> = BTreeMap::new();
    let mut post = Post::default();
    let by_addr = |v: &Value| -> Result<BTreeMap<Address, Value>> {
        let mut m = BTreeMap::new();
        if let Some(o) = v.as_object() {
            for (a, x) in o {
                m.insert(a.parse::<Address>()?, x.clone());
            }
        }
        Ok(m)
    };
    for t in trace.as_array().ok_or_else(|| anyhow!("diff trace: not an array"))? {
        let r = t.get("result").ok_or_else(|| anyhow!("diff trace: no result"))?;
        let tpre = by_addr(&r["pre"])?;
        let tpost = by_addr(&r["post"])?;
        for (a, x) in &tpre {
            let Some(px) = tpost.get(a) else {
                // Deleted (SELFDESTRUCT): the account and its storage are gone.
                cur.insert(*a, Acct::default());
                post.accounts.insert(*a, Acct::default());
                post.deleted.insert(*a);
                post.storage.retain(|(x, _), _| x != a);
                continue;
            };
            // A slot in pre but not in post went to zero.
            if let Some(st) = x.get("storage").and_then(Value::as_object) {
                let pst = px.get("storage").and_then(Value::as_object);
                for k in st.keys() {
                    if !pst.is_some_and(|p| p.contains_key(k)) {
                        post.storage.insert((*a, crate::state::mask(hu(k)?)), U256::ZERO);
                    }
                }
            }
        }
        for (a, x) in &tpost {
            // A field missing from `post` equals the tx's own `pre` (CaptureTxEnd
            // compares against it). That is not always the block prestate: a
            // created account is traced after SetNonce(1) (see merge_prestate).
            let mut acc = match tpre.get(a) {
                Some(x) => acct_from(x)?,
                None => cur.get(a).cloned().or_else(|| pre.accounts.get(a).cloned()).unwrap_or_default(),
            };
            if let Some(b) = x.get("balance").and_then(Value::as_str) {
                acc.balance = hu(b)?;
            }
            if let Some(n) = x.get("nonce") {
                acc.nonce = n.as_u64().ok_or_else(|| anyhow!("nonce"))?;
            }
            if let Some(c) = x.get("code").and_then(Value::as_str) {
                acc.code = c.parse().map_err(|e| anyhow!("code: {e}"))?;
            }
            cur.insert(*a, acc.clone());
            post.accounts.insert(*a, acc);
            if let Some(st) = x.get("storage").and_then(Value::as_object) {
                for (k, v) in st {
                    post.storage.insert((*a, crate::state::mask(hu(k)?)), hu(v.as_str().ok_or_else(|| anyhow!("slot"))?)?);
                }
            }
        }
    }
    Ok(post)
}

/// Every difference between our post-state (the overlay over the prestate)
/// and the chain's: over the union of the keys the chain changed, the keys
/// it reported, and the keys we wrote. Empty = equal.
pub fn compare_state(db: &Db<MapBase>, post: &Post) -> Vec<String> {
    let mut diffs = Vec::new();
    let (accts, wiped, slots) = db.touched();
    let pre = db.base.pre.borrow().clone();
    let ours_acct = |a: &Address| -> Acct {
        match accts.iter().find(|(x, _)| x == a) {
            Some((_, None)) => Acct::default(),
            Some((_, Some((i, _)))) => {
                let code = if i.is_empty_code_hash() { Bytes::new() } else { db.code_of(i.code_hash).map(|c| c.original_bytes()).unwrap_or_default() };
                Acct { balance: i.balance, nonce: i.nonce, code }
            }
            None => pre.accounts.get(a).cloned().unwrap_or_default(),
        }
    };
    let theirs_acct = |a: &Address| -> Acct { post.accounts.get(a).cloned().or_else(|| pre.accounts.get(a).cloned()).unwrap_or_default() };
    let mut keys: BTreeSet<Address> = post.accounts.keys().copied().collect();
    keys.extend(post.deleted.iter().copied());
    keys.extend(accts.iter().map(|(a, _)| *a));
    for a in &keys {
        let (o, t) = (ours_acct(a), theirs_acct(a));
        if o.balance != t.balance {
            diffs.push(format!("account {a} balance: ours {:#x} chain {:#x} (pre {:#x})", o.balance, t.balance, pre.accounts.get(a).map(|x| x.balance).unwrap_or_default()));
        }
        if o.nonce != t.nonce {
            diffs.push(format!("account {a} nonce: ours {} chain {}", o.nonce, t.nonce));
        }
        if o.code_hash() != t.code_hash() {
            diffs.push(format!("account {a} code hash: ours {} chain {}", o.code_hash(), t.code_hash()));
        }
    }
    let mut skeys: BTreeSet<(Address, U256)> = post.storage.keys().copied().collect();
    skeys.extend(slots.iter().map(|(a, k, _)| (*a, *k)));
    for a in wiped.iter().chain(post.deleted.iter()) {
        skeys.extend(pre.storage.keys().filter(|(x, _)| x == a).copied());
    }
    for (a, k) in &skeys {
        let o = db.post_storage(*a, *k);
        let t = match post.storage.get(&(*a, *k)) {
            Some(v) => *v,
            None if post.deleted.contains(a) => U256::ZERO,
            None => pre.storage.get(&(*a, *k)).copied().unwrap_or_default(),
        };
        if o != t {
            diffs.push(format!("storage {a} {k:#066x}: ours {o:#x} chain {t:#x}"));
        }
    }
    diffs
}

/// Our receipts against the RPC's, field by field.
pub fn compare_receipts(ours: &exec::exec::BlockResult, rpc: &[Value], base_fee: u64, txs: &[block::Tx]) -> Vec<String> {
    use alloy_consensus::TxReceipt;
    let mut d = Vec::new();
    if ours.txs.len() != rpc.len() {
        d.push(format!("receipt count: ours {} rpc {}", ours.txs.len(), rpc.len()));
        return d;
    }
    for (i, (o, r)) in ours.txs.iter().zip(rpc).enumerate() {
        let h = |k: &str| r.get(k).and_then(Value::as_str).map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(u64::MAX));
        let tag = format!("tx {i} {}", o.hash);
        if r.get("transactionHash").and_then(Value::as_str).and_then(|s| s.parse::<B256>().ok()) != Some(o.hash) {
            d.push(format!("{tag}: rpc receipt is for {}", r["transactionHash"]));
        }
        if h("status") != Some(o.status as u64) {
            d.push(format!("{tag} status: ours {} rpc {:?}", o.status, h("status")));
        }
        if h("gasUsed") != Some(o.gas_used) {
            d.push(format!("{tag} gasUsed: ours {} rpc {:?}", o.gas_used, h("gasUsed")));
        }
        if h("cumulativeGasUsed") != Some(o.cumulative_gas_used) {
            d.push(format!("{tag} cumulativeGasUsed: ours {} rpc {:?}", o.cumulative_gas_used, h("cumulativeGasUsed")));
        }
        let t = &txs[i];
        let tip = if t.tx_type == 2 { (t.gas_tip).min(t.gas_price.saturating_sub(base_fee as u128)) } else { t.gas_price.saturating_sub(base_fee as u128) };
        let egp = base_fee as u128 + tip;
        let rpc_egp = r.get("effectiveGasPrice").and_then(Value::as_str).map(|s| u128::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(u128::MAX));
        if rpc_egp != Some(egp) {
            d.push(format!("{tag} effectiveGasPrice: ours {egp} (base fee {base_fee}) rpc {rpc_egp:?}"));
        }
        let bloom: alloy_primitives::Bloom = r.get("logsBloom").and_then(Value::as_str).and_then(|s| s.parse().ok()).unwrap_or_default();
        if bloom != o.receipt.bloom() {
            d.push(format!("{tag} logsBloom differs"));
        }
        let logs = o.receipt.logs();
        let rl = r["logs"].as_array().cloned().unwrap_or_default();
        if logs.len() != rl.len() {
            d.push(format!("{tag} log count: ours {} rpc {}", logs.len(), rl.len()));
            continue;
        }
        for (j, (l, x)) in logs.iter().zip(&rl).enumerate() {
            let addr: Option<Address> = x["address"].as_str().and_then(|s| s.parse().ok());
            let topics: Vec<B256> = x["topics"].as_array().map(|a| a.iter().filter_map(|t| t.as_str()?.parse().ok()).collect()).unwrap_or_default();
            let data: Bytes = x["data"].as_str().and_then(|s| s.parse().ok()).unwrap_or_default();
            if addr != Some(l.address) || topics != l.topics() || data != l.data.data {
                d.push(format!("{tag} log {j}: ours {:?} rpc {}", l, x));
            }
        }
    }
    d
}
