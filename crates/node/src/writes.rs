//! Keep state key preimages until consensus decides the candidate's fate.
use crate::base::Reads;
use alloy_primitives::{keccak256, Address, U256};
use anyhow::{ensure, Context, Result};
use sae::state::{Base, Db};
use std::collections::{BTreeMap, HashSet};
use store::{Account, AccountWrite, AcctChange, BlockWrites, EMPTY_CODE, H256};

pub struct Keys {
    pub address: store::Address,
    pub slots: Vec<H256>,
}

pub struct Delta {
    pub writes: BlockWrites,
    /// Same order as writes.accounts and each AccountWrite's slots.
    pub keys: Vec<Keys>,
    /// A client may be cold even when the code is already stored locally.
    pub deployed: BTreeMap<H256, Vec<u8>>,
}

pub fn build<B: Base>(
    db: &Db<B>,
    parent: &impl Reads,
    height: u64,
    block_hash: H256,
) -> Result<Delta> {
    let (mut accounts, wiped, slots) = db.touched();
    let wiped: HashSet<_> = wiped.into_iter().collect();
    let mut by: BTreeMap<Address, Vec<(U256, U256)>> = BTreeMap::new();
    for (a, k, v) in slots {
        by.entry(a).or_default().push((k, v));
    }
    accounts.sort_unstable_by_key(|(a, _)| *a);
    let mut writes = BlockWrites {
        height,
        block_hash,
        ..Default::default()
    };
    let mut keys = Vec::new();
    let mut deployed = BTreeMap::new();
    for (a, info) in accounts {
        let address = a.0 .0;
        let prev = parent.account(&address)?;
        let mut slots = by.remove(&a).unwrap_or_default();
        let mut preimages = Keys {
            address,
            slots: Vec::with_capacity(slots.len()),
        };
        let mut aw = AccountWrite::by_addr(&address, AcctChange::None);
        if let Some((i, multicoin)) = info {
            let account = Account {
                nonce: i.nonce,
                balance: i.balance.to_be_bytes(),
                code_hash: i.code_hash.0,
                multicoin,
            };
            if prev != Some(account) {
                aw.change = AcctChange::Set(account);
            }
            aw.wipe_storage = wiped.contains(&a) && prev.is_some();
            let hash = account.code_hash;
            if hash != EMPTY_CODE
                && (aw.wipe_storage || prev.map(|p| p.code_hash) != Some(hash))
                && !deployed.contains_key(&hash)
            {
                let code = if let Some(known) = parent.code(&hash)? {
                    known.to_vec()
                } else {
                    let bytes = db
                        .code_of(i.code_hash)
                        .with_context(|| format!("block {height}: missing code for {a}"))?
                        .original_bytes()
                        .to_vec();
                    ensure!(
                        keccak256(&bytes) == i.code_hash,
                        "block {height}: invalid code for {a}"
                    );
                    writes.codes.push((hash, bytes.clone()));
                    bytes
                };
                deployed.insert(hash, code);
            }
            slots.sort_unstable_by_key(|(k, _)| *k);
            for (k, v) in slots {
                let slot = k.to_be_bytes::<32>();
                aw.set_slot(&slot, v.to_be_bytes());
                preimages.slots.push(slot);
            }
        } else if prev.is_some() {
            aw.change = AcctChange::Delete;
        }
        if aw.change != AcctChange::None || aw.wipe_storage || !aw.slots.is_empty() {
            keys.push(preimages);
            writes.accounts.push(aw);
        }
    }
    ensure!(by.is_empty(), "block {height}: storage without account");
    Ok(Delta {
        writes,
        keys,
        deployed,
    })
}
