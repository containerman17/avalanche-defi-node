//! A block's write set (the executor's output) and its binary encoding (write log and
//! recorded write streams).

use crate::keccak::keccak256;
use crate::types::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcctChange {
    /// fields unchanged (only storage written)
    None,
    Set(Account),
    /// self-destruct or EIP-161 removal: account and storage gone
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountWrite {
    /// keccak(address)
    pub key: H256,
    pub change: AcctChange,
    /// drop the old storage before applying `slots` (re-creation over a destroyed account)
    pub wipe_storage: bool,
    /// (keccak(slot), value); zero value = clear
    pub slots: Vec<(H256, H256)>,
}

impl AccountWrite {
    pub fn by_addr(addr: &Address, change: AcctChange) -> AccountWrite {
        AccountWrite { key: keccak256(addr), change, wipe_storage: false, slots: Vec::new() }
    }
    pub fn set_slot(&mut self, slot: &H256, v: H256) {
        self.slots.push((keccak256(slot), v));
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockWrites {
    pub height: u64,
    pub block_hash: H256,
    pub accounts: Vec<AccountWrite>,
    /// new code by hash (keccak checked on apply)
    pub codes: Vec<(H256, Vec<u8>)>,
}

impl BlockWrites {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.block_hash);
        out.extend_from_slice(&(self.accounts.len() as u32).to_le_bytes());
        for a in &self.accounts {
            out.extend_from_slice(&a.key);
            match &a.change {
                AcctChange::None => out.push(0),
                AcctChange::Set(x) => {
                    out.push(1);
                    out.extend_from_slice(&x.nonce.to_le_bytes());
                    out.extend_from_slice(&x.balance);
                    out.extend_from_slice(&x.code_hash);
                    out.push(x.multicoin as u8);
                }
                AcctChange::Delete => out.push(2),
            }
            out.push(a.wipe_storage as u8);
            out.extend_from_slice(&(a.slots.len() as u32).to_le_bytes());
            for (k, v) in &a.slots {
                out.extend_from_slice(k);
                out.extend_from_slice(v);
            }
        }
        out.extend_from_slice(&(self.codes.len() as u32).to_le_bytes());
        for (h, c) in &self.codes {
            out.extend_from_slice(h);
            out.extend_from_slice(&(c.len() as u32).to_le_bytes());
            out.extend_from_slice(c);
        }
    }

    pub fn decode(b: &[u8]) -> Result<(BlockWrites, usize)> {
        let mut r = Rd { b, p: 0 };
        let height = r.u64()?;
        let block_hash = r.h()?;
        let n = r.u32()? as usize;
        let mut accounts = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            let key = r.h()?;
            let change = match r.u8()? {
                0 => AcctChange::None,
                1 => AcctChange::Set(Account { nonce: r.u64()?, balance: r.h()?, code_hash: r.h()?, multicoin: r.u8()? != 0 }),
                2 => AcctChange::Delete,
                _ => return corrupt("writes: change tag"),
            };
            let wipe_storage = r.u8()? != 0;
            let m = r.u32()? as usize;
            let mut slots = Vec::with_capacity(m.min(1 << 16));
            for _ in 0..m {
                slots.push((r.h()?, r.h()?));
            }
            accounts.push(AccountWrite { key, change, wipe_storage, slots });
        }
        let nc = r.u32()? as usize;
        let mut codes = Vec::with_capacity(nc.min(1 << 10));
        for _ in 0..nc {
            let h = r.h()?;
            let l = r.u32()? as usize;
            codes.push((h, r.bytes(l)?.to_vec()));
        }
        Ok((BlockWrites { height, block_hash, accounts, codes }, r.p))
    }
}

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl Rd<'_> {
    fn bytes(&mut self, n: usize) -> Result<&[u8]> {
        if self.p + n > self.b.len() {
            return corrupt("writes: truncated");
        }
        self.p += n;
        Ok(&self.b[self.p - n..self.p])
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.bytes(8)?.try_into().unwrap()))
    }
    fn h(&mut self) -> Result<H256> {
        Ok(self.bytes(32)?.try_into().unwrap())
    }
}

/// A recorded write stream: `[u32 len][BlockWrites]...`.
pub fn read_stream(b: &[u8]) -> Result<Vec<BlockWrites>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        if p + 4 > b.len() {
            return corrupt("stream: truncated length");
        }
        let n = u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize;
        p += 4;
        if p + n > b.len() {
            return corrupt("stream: truncated record");
        }
        let (w, used) = BlockWrites::decode(&b[p..p + n])?;
        if used != n {
            return corrupt("stream: record length");
        }
        out.push(w);
        p += n;
    }
    Ok(out)
}

pub fn write_stream(ws: &[BlockWrites]) -> Vec<u8> {
    let mut out = Vec::new();
    for w in ws {
        let mut b = Vec::new();
        w.encode(&mut b);
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(&b);
    }
    out
}
