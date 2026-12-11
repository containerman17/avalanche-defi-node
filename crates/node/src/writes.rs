//! The executor's block overlay (sae `Db::touched`) as the store's write set.

use alloy_primitives::{keccak256, Address, U256};
use anyhow::{bail, Result};
use sae::state::{Base, Db};
use std::collections::{BTreeMap, HashSet};
use store::{Account, AccountWrite, AcctChange, BlockWrites, EMPTY_CODE};

/// What a block touched, by preimage (for the diff on a wrong root).
#[derive(Clone, Debug, Default)]
pub struct Touched {
    pub height: u64,
    pub accounts: Vec<Address>,
    /// each touched account's value before the block (`accounts` order): the undo of the block
    pub pre_accts: Vec<Option<Account>>,
    pub slots: Vec<(Address, U256)>,
    /// the block's write set (as the store applies it), for hooks that keep recent blocks
    pub writes: Option<std::sync::Arc<BlockWrites>>,
    /// the block's change sets per tx (`sae::run::execute_recorded`: set 0 = block-level writes,
    /// 1 + i = tx i, then the atomic ops), live layers only and only under `LCfg::record_txs`
    pub tx_sets: Option<std::sync::Arc<Vec<sae::state::Change>>>,
    /// gas used per tx (with `tx_sets`)
    pub tx_gas: Vec<u64>,
    /// (base fee, parent time) the block ran with (with `tx_sets`): a tx re-run on this block's
    /// states uses the same executor inputs
    pub tx_env: Option<(u64, u64)>,
}

/// Builds block `height`'s write set. `store` is the state before the block.
///
/// The multicoin flag comes from the overlay (`touched()`): it is sticky, and a delete
/// and re-creation inside one block clears it.
pub fn build<B: Base, R: crate::base::Reads + ?Sized>(db: &Db<B>, store: &R, height: u64, block_hash: [u8; 32]) -> Result<(BlockWrites, Touched)> {
    let (accts, wiped, slots) = db.touched();
    let wiped: HashSet<Address> = wiped.into_iter().collect();
    let mut by: BTreeMap<Address, Vec<(U256, U256)>> = BTreeMap::new();
    for (a, k, v) in &slots {
        by.entry(*a).or_default().push((*k, *v));
    }
    let mut w = BlockWrites { height, block_hash, accounts: Vec::with_capacity(accts.len()), codes: Vec::new() };
    let mut t = Touched { height, ..Default::default() };
    let mut seen = HashSet::new();
    for (a, info) in &accts {
        seen.insert(*a);
        t.accounts.push(*a);
        let prev = store.account(&a.0 .0)?;
        t.pre_accts.push(prev);
        let mut aw = AccountWrite::by_addr(&a.0 .0, AcctChange::None);
        match info {
            None => {
                if prev.is_none() {
                    continue; // never existed: nothing to delete
                }
                aw.change = AcctChange::Delete;
            }
            Some((i, multicoin)) => {
                let acc = Account { nonce: i.nonce, balance: i.balance.to_be_bytes::<32>(), code_hash: i.code_hash.0, multicoin: *multicoin };
                if prev != Some(acc) {
                    aw.change = AcctChange::Set(acc);
                }
                aw.wipe_storage = wiped.contains(a) && prev.is_some();
                if acc.code_hash != EMPTY_CODE && store.code(&acc.code_hash)?.is_none() && !w.codes.iter().any(|(h, _)| *h == acc.code_hash) {
                    let Some(c) = db.code_of(i.code_hash) else { bail!("block {height}: no code for {a} ({})", i.code_hash) };
                    let c = c.original_bytes().to_vec();
                    if keccak256(&c) != i.code_hash {
                        bail!("block {height}: code of {a} does not hash to its code hash");
                    }
                    w.codes.push((acc.code_hash, c));
                }
                for (k, v) in by.get(a).into_iter().flatten() {
                    aw.set_slot(&k.to_be_bytes::<32>(), v.to_be_bytes::<32>());
                    t.slots.push((*a, *k));
                }
            }
        }
        if aw.change == AcctChange::None && !aw.wipe_storage && aw.slots.is_empty() {
            continue;
        }
        w.accounts.push(aw);
    }
    for (a, s) in &by {
        if !seen.contains(a) {
            bail!("block {height}: slots written for {a} without an account entry ({} slots)", s.len());
        }
    }
    t.writes = Some(std::sync::Arc::new(w.clone()));
    Ok((w, t))
}
