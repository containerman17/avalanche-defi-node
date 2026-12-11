//! One SAE block on a state (vms/saexec/execution.go:300-470, v1.15.3):
//! beacon root (a no-op without the contract), the txs through the copied
//! revm executor with the clock's base fee and no gas pool, then the
//! end-of-block atomic ops; returns what the clock needs (gas consumed).

use crate::atomic;
use crate::header::CBlock;
use crate::net::Net;
use crate::state::{Base, Db};
use alloy_primitives::{address, Address};
use anyhow::{bail, Context, Result};
use exec::exec::{BlockResult, Executor, Trace};
use revm::Database;

/// EIP-4788 BEACON_ROOTS_ADDRESS.
pub const BEACON_ROOTS: Address = address!("000F3df6D732807Ef1319fB7B8bB8522d0Beac02");

pub struct Outcome<B: Base> {
    pub result: BlockResult,
    /// Sum of receipt gasUsed (incl. the ACP-194 minimum) plus op gas.
    pub gas_consumed: u64,
    pub op_gas: u64,
    pub atomic_txs: usize,
    pub op_accounts: Vec<Address>,
    pub db: Db<B>,
    pub predicates_trusted: u64,
}

pub fn execute<B: Base>(net: Net, blk: &CBlock, base_fee: u64, parent_time: u64, base: B) -> Result<Outcome<B>> {
    execute_with(net, blk, base_fee, parent_time, base, false)
}

/// `execute`, with `keep_reads`: every tx result lists the storage slots it loaded.
pub fn execute_with<B: Base>(net: Net, blk: &CBlock, base_fee: u64, parent_time: u64, base: B, keep_reads: bool) -> Result<Outcome<B>> {
    run(net, blk, base_fee, parent_time, base, keep_reads, false)
}

/// `execute`, with the writes cut into change sets (`Outcome::db.sets`): set 0 = the
/// block-level writes before the txs (precompile activations, state upgrades), set 1 + i =
/// tx i, the last set = the end-of-block atomic ops.
pub fn execute_recorded<B: Base>(net: Net, blk: &CBlock, base_fee: u64, parent_time: u64, base: B) -> Result<Outcome<B>> {
    run(net, blk, base_fee, parent_time, base, false, true)
}

fn run<B: Base>(net: Net, blk: &CBlock, base_fee: u64, parent_time: u64, base: B, keep_reads: bool, record: bool) -> Result<Outcome<B>> {
    let h = &blk.header;
    if blk.version != 0 {
        bail!("block {}: version {} (must be 0)", h.number, blk.version);
    }
    let mut db = Db::new(base);
    if record {
        db.record_changes();
    }
    // core.SetBeaconBlockRoot (libevm state_processor.libevm.go:34-45) writes
    // only when ParentBeaconRoot is set and the contract's code hash is the
    // EIP-4788 one; there is no code on either chain (measured 2026-11-27).
    if h.parent_beacon_root.is_some() {
        let a = db.basic(BEACON_ROOTS).unwrap();
        if a.is_some_and(|i| !i.is_empty_code_hash()) {
            bail!("block {}: the beacon roots contract has code: SetBeaconBlockRoot is not implemented", h.number);
        }
    }
    let mut ex = Executor::open(net.config(), db);
    ex.set_coreth();
    ex.trace = Trace::Noop;
    ex.sae = true;
    ex.keep_reads = keep_reads;
    let eb = block::Block {
        height: h.number,
        hash: blk.hash,
        container_id: blk.hash,
        header: h.exec_header(base_fee),
        header_rlp: Default::default(),
        txs: blk.txs.clone(),
        container: Default::default(),
        pvm: None,
    };
    let result = ex.execute_block(&eb, parent_time).with_context(|| format!("execute block {}", h.number))?;
    let predicates_trusted = ex.predicates_trusted;
    let mut db = into_db(ex);
    let atx = atomic::decode(&blk.ext_data).with_context(|| format!("block {} atomic txs", h.number))?;
    let ops = atomic::ops(&atx, atomic::avax_asset(net))?;
    let mut op_gas = 0u64;
    let mut op_accounts = Vec::new();
    for op in &ops {
        op_gas += op.gas;
        db.apply_op(op).with_context(|| format!("block {} atomic op", h.number))?;
        op_accounts.extend(op.burn.keys().copied());
        op_accounts.extend(op.mint.keys().copied());
    }
    db.cut();
    Ok(Outcome { gas_consumed: result.gas_used + op_gas, result, op_gas, atomic_txs: atx.len(), op_accounts, db, predicates_trusted })
}

/// The txs of `blk` on `base` for their reads only (the node's prefetch: `base` answers
/// unknown state with guesses): lenient (`Executor::set_lenient`), no atomic ops, the state
/// and the results are thrown away.
pub fn speculate<B: Base>(net: Net, blk: &CBlock, base_fee: u64, parent_time: u64, base: B) -> Result<()> {
    let h = &blk.header;
    let mut ex = Executor::open(net.config(), Db::new(base));
    ex.set_coreth();
    ex.trace = Trace::Noop;
    ex.sae = true;
    ex.set_lenient();
    let eb = block::Block {
        height: h.number,
        hash: blk.hash,
        container_id: blk.hash,
        header: h.exec_header(base_fee),
        header_rlp: Default::default(),
        txs: blk.txs.clone(),
        container: Default::default(),
        pvm: None,
    };
    ex.execute_block(&eb, parent_time)?;
    Ok(())
}

/// eth_call messages on one state in one block's context (subnet-evm DoCall rules, see
/// `Executor::call`); nothing is committed, the read cache stays across calls.
pub struct Caller<B: Base> {
    ex: Executor<Db<B>>,
    head: block::Header,
}

impl<B: Base> Caller<B> {
    pub fn new(net: Net, h: &crate::header::CHeader, base_fee: u64, base: B) -> Caller<B> {
        let mut ex = Executor::open(net.config(), Db::new(base));
        ex.set_coreth();
        ex.trace = Trace::Off;
        ex.sae = true;
        Caller { ex, head: h.exec_header(base_fee) }
    }

    /// (success, gas used, output: the return data or the revert data)
    pub fn call(&mut self, from: Address, to: Address, data: Vec<u8>, gas: u64) -> Result<(bool, u64, Vec<u8>)> {
        let msg = exec::exec::CallMsg { from, to: Some(to), gas, gas_price: 0, value: Default::default(), data: data.into() };
        let o = self.ex.call(&self.head, &msg)?;
        Ok((!o.revert && o.halt.is_none(), o.gas_used, o.output.to_vec()))
    }

    /// `call`, and the storage slots the message changed (address, slot, new value).
    pub fn call_writes(&mut self, from: Address, to: Address, data: Vec<u8>, gas: u64) -> Result<(bool, Vec<(Address, alloy_primitives::U256, alloy_primitives::U256)>)> {
        self.ex.keep_call_writes = true;
        let r = self.call(from, to, data, gas);
        self.ex.keep_call_writes = false;
        Ok((r?.0, std::mem::take(&mut self.ex.call_writes)))
    }
}

fn into_db<B: Base>(ex: Executor<Db<B>>) -> Db<B> {
    ex.into_db()
}
