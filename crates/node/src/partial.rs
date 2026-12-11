//! A partial store from the exec executor's recorded prestates (sae `state/<n>.json.gz`):
//! the union of the prestates of blocks [from, to], each key at its value in the first block
//! that reads it (a key a block writes is read by it first, so the union is the state after
//! from-1 for every key the range touches). Roots of such a store are its own, not the
//! chain's: the per-block check is the recorded post values.

use alloy_primitives::{keccak256, Address, B256, U256};
use anyhow::{bail, Result};
use sae::oracle::Post;
use sae::state::Prestate;
use std::collections::BTreeMap;
use std::path::Path;
use store::sim::Model;
use store::{Account, Store, EMPTY_CODE};

pub struct Recorded {
    pub pre: Prestate,
    pub posts: BTreeMap<u64, Post>,
}

pub fn load(state_dir: &Path, from: u64, to: u64) -> Result<Recorded> {
    let mut pre = Prestate::default();
    let mut posts = BTreeMap::new();
    for n in from..=to {
        let v = sae::oracle::read_gz(state_dir.join(format!("{n}.json.gz")).to_str().unwrap())?;
        let p = sae::oracle::prestate_from(&v["pre"])?;
        for (a, x) in p.accounts {
            pre.accounts.entry(a).or_insert(x);
        }
        for (k, x) in p.storage {
            pre.storage.entry(k).or_insert(x);
        }
        for (k, x) in p.block_hashes {
            pre.block_hashes.entry(k).or_insert(x);
        }
        posts.insert(n, sae::oracle::post_from(&v["post"])?);
    }
    Ok(Recorded { pre, posts })
}

/// The prestate as a store model (hashed keys). Empty accounts are absent.
pub fn model(pre: &Prestate) -> Model {
    let mut m = Model::default();
    for (a, x) in &pre.accounts {
        if x.is_empty() {
            continue;
        }
        let code_hash = x.code_hash();
        if !x.code.is_empty() {
            m.codes.insert(code_hash.0, x.code.to_vec());
        }
        let acc = Account { nonce: x.nonce, balance: x.balance.to_be_bytes::<32>(), code_hash: code_hash.0, multicoin: false };
        m.accts.insert(keccak256(a).0, (acc, BTreeMap::new()));
    }
    for ((a, k), v) in &pre.storage {
        if v.is_zero() {
            continue;
        }
        let Some(e) = m.accts.get_mut(&keccak256(a).0) else { continue };
        e.1.insert(keccak256(k.to_be_bytes::<32>()).0, v.to_be_bytes::<32>());
    }
    m
}

/// Every recorded post value of block n equals the store's.
pub fn check_post(store: &Store, post: &Post) -> Result<usize> {
    let mut n = 0;
    for (a, x) in &post.accounts {
        let ours = store.account(&a.0 .0)?;
        let want = if x.is_empty() { None } else { Some((x.nonce, x.balance, x.code_hash())) };
        let got = ours.filter(|o| !(o.nonce == 0 && o.balance == [0; 32] && o.code_hash == EMPTY_CODE)).map(|o| (o.nonce, U256::from_be_bytes(o.balance), B256::from(o.code_hash)));
        if got != want {
            bail!("account {a}: store {got:?} chain {want:?}");
        }
        n += 1;
    }
    for ((a, k), v) in &post.storage {
        let got = U256::from_be_bytes(store.storage(&a.0 .0, &k.to_be_bytes::<32>())?);
        if got != *v {
            bail!("slot {a} {k:#x}: store {got:#x} chain {v:#x}");
        }
        n += 1;
    }
    for a in &post.deleted {
        let _: &Address = a;
        if store.account(&a.0 .0)?.is_some() {
            bail!("account {a}: the chain deleted it, the store holds it");
        }
    }
    Ok(n)
}
