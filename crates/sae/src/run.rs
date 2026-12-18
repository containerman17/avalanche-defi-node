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
    run(net, blk, base_fee, parent_time, base, keep_reads, false, None)
}

/// `execute`, with the writes cut into change sets (`Outcome::db.sets`): set 0 = the
/// block-level writes before the txs (precompile activations, state upgrades), set 1 + i =
/// tx i, the last set = the end-of-block atomic ops.
pub fn execute_recorded<B: Base>(net: Net, blk: &CBlock, base_fee: u64, parent_time: u64, base: B) -> Result<Outcome<B>> {
    run(net, blk, base_fee, parent_time, base, false, true, None)
}

/// Apply the same SAE block rules as live execution, with a request-local inspector.
pub fn execute_traced<B: Base>(net: Net, blk: &CBlock, base_fee: u64, parent_time: u64, base: B, trace: Trace) -> Result<Outcome<B>> {
    run(net, blk, base_fee, parent_time, base, false, false, Some(trace))
}

pub struct Recorded {
    /// Same cuts as execute_recorded, including the first and last sets.
    pub sets: Vec<crate::state::Change>,
    /// (Success, individual gas used) in block order.
    pub txs: Vec<(bool, u64)>,
}

pub fn execute_changes<B: Base>(net: Net, blk: &CBlock, base_fee: u64, parent_time: u64, base: B) -> Result<Recorded> {
    let (mut ex, eb) = prepare(net, blk, base_fee, base, false, true)?;
    let txs = ex.execute_statuses(&eb, parent_time).with_context(|| format!("execute block {}", blk.header.number))?;
    let (db, ..) = finish(net, blk, ex)?;
    Ok(Recorded { sets: db.sets, txs })
}

fn run<B: Base>(net: Net, blk: &CBlock, base_fee: u64, parent_time: u64, base: B, keep_reads: bool, record: bool, trace: Option<Trace>) -> Result<Outcome<B>> {
    let (mut ex, eb) = prepare(net, blk, base_fee, base, keep_reads, record)?;
    if let Some(trace) = trace {
        ex.set_trace(trace);
    }
    let result = ex.execute_block(&eb, parent_time).with_context(|| format!("execute block {}", blk.header.number))?;
    let predicates_trusted = ex.predicates_trusted;
    let (db, op_gas, atomic_txs, op_accounts) = finish(net, blk, ex)?;
    Ok(Outcome { gas_consumed: result.gas_used + op_gas, result, op_gas, atomic_txs, op_accounts, db, predicates_trusted })
}

fn prepare<B: Base>(net: Net, blk: &CBlock, base_fee: u64, base: B, keep_reads: bool, record: bool) -> Result<(Executor<Db<B>>, block::Block)> {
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
    Ok((ex, eb))
}

fn finish<B: Base>(net: Net, blk: &CBlock, ex: Executor<Db<B>>) -> Result<(Db<B>, u64, usize, Vec<Address>)> {
    let h = &blk.header;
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
    Ok((db, op_gas, atx.len(), op_accounts))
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

#[cfg(test)]
mod recorded_tests {
    use super::*;
    use crate::header::CHeader;
    use crate::state::{Acct, Change, MapBase, Prestate};
    use alloy_primitives::{hex, U256};

    const NET: Net = Net::Mainnet;
    const SENDER: Address = Address::new([0x11; 20]);
    const WRITE: Address = Address::new([0x22; 20]);
    const REVERT: Address = Address::new([0x33; 20]);

    fn base() -> MapBase<'static> {
        let mut p = Prestate::default();
        p.accounts.insert(Address::ZERO, Acct::default());
        p.accounts.insert(SENDER, Acct { balance: U256::from(1_000_000), ..Default::default() });
        // Both write slot zero. The first emits a log, the second rolls the write back.
        p.accounts.insert(WRITE, Acct { code: hex!("602a60005560006000a000").to_vec().into(), ..Default::default() });
        p.accounts.insert(REVERT, Acct { code: hex!("602b60005560006000fd").to_vec().into(), ..Default::default() });
        for a in [WRITE, REVERT] {
            p.storage.insert((a, U256::ZERO), U256::from(7));
        }
        MapBase::new(p, None)
    }

    fn block() -> CBlock {
        let header = CHeader { number: 7, time: NET.helicon() + 1, gas_limit: 1_000_000, ..Default::default() };
        // Legacy envelopes at consecutive nonces, with distinct ACP-194 minimum charges.
        let txs = [
            hex!("e08002830186a094222222222222222222222222222222222222222280801b0101"),
            hex!("e001028301d4c094333333333333333333333333333333333333333380801b0101"),
        ]
        .map(|raw| {
            let mut tx = block::eth::decode_tx(raw.to_vec().into()).unwrap();
            tx.sender = Some(SENDER);
            tx
        });
        CBlock { header, hash: Default::default(), txs: txs.into(), version: 0, ext_data: Default::default() }
    }

    #[test]
    fn changes_match_each_cut() {
        let mut b = block();
        for n in [2, 0] {
            b.txs.truncate(n);
            let full = execute_recorded(NET, &b, 1, NET.helicon(), base()).unwrap();
            if n == 2 {
                assert_eq!(full.result.gas_used, 110_000);
                assert_eq!(full.result.txs[0].cumulative_gas_used, 50_000);
                assert_eq!(full.result.txs[1].cumulative_gas_used, 110_000);
                assert_eq!(full.result.receipts_root, alloy_primitives::b256!("5c38126976e07d47aed58620a3eaf4539d13b80980f8ab110b33e72e1cde2098"));
                assert_eq!(alloy_primitives::keccak256(full.result.bloom.as_slice()), alloy_primitives::b256!("b4aa21ad0ad354d4bf266834b59330aac756bd36cbd41079566d4754a786f90b"));
            } else {
                assert_eq!(full.result.gas_used, 0);
                assert_eq!(full.result.receipts_root, alloy_trie::EMPTY_ROOT_HASH);
                assert_eq!(full.result.bloom, alloy_primitives::Bloom::default());
            }
            let compact = execute_changes(NET, &b, 1, NET.helicon(), base()).unwrap();
            assert_eq!(compact.sets, full.db.sets);
            assert_eq!(compact.txs, full.result.txs.iter().map(|t| (t.status, t.gas_used)).collect::<Vec<_>>());
            assert_eq!(compact.sets.len(), n + 2);
            assert_eq!(compact.sets[0], Change::default());
            assert_eq!(compact.sets[n + 1], Change::default());
            if n == 2 {
                assert_eq!(compact.txs, [(true, 50_000), (false, 60_000)]);
                assert_eq!(compact.sets[1].slots, [(WRITE, U256::ZERO, U256::from(42))]);
                assert_eq!(compact.sets[1].pre, [U256::from(7)]);
                assert!(compact.sets[2].slots.is_empty());
                assert!(compact.sets[2].accts.iter().any(|(a, _)| *a == SENDER));
            }
        }
    }

    #[test]
    fn changes_preserve_errors() {
        let check = |b: &CBlock| {
            let full = execute_recorded(NET, b, 1, NET.helicon(), base()).err().unwrap();
            let compact = execute_changes(NET, b, 1, NET.helicon(), base()).err().unwrap();
            assert_eq!(format!("{compact:#}"), format!("{full:#}"));
        };
        let mut b = block();
        b.ext_data = vec![0].into();
        check(&b);
        let mut b = block();
        b.txs[1].nonce = 0;
        check(&b);
        let mut b = block();
        b.txs[0].sender = None;
        check(&b);
        let mut b = block();
        b.version = 1;
        check(&b);
    }
}
