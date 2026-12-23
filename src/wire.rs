//! Little endian. Frame length excludes its own u32. Every frame then contains
//! kind:u8 and id:u64. Events have id 0. Requests use distinct nonzero IDs.
use anyhow::{ensure, Result};
use follower::Forecast;
use node::layers::Executed;
use store::{Account, AcctChange};

// Old clients must never accidentally submit an unguarded batch.
pub const READ: u8 = 0x10;
pub const SEND: u8 = 0x11;
pub const TEMPLATE: u8 = 0x12;

pub const ACCOUNT: u8 = 1;
pub const SLOT: u8 = 2;
pub const CODE: u8 = 3;

pub const RESULT: u8 = 0x40;
pub const ERROR: u8 = 0x41;
pub const NOT_READY: u8 = 0x42;
pub const OUT_OF_RANGE: u8 = 0x43;
pub const UNCERTAIN: u8 = 0x44;

pub const HEAD: u8 = 0x90;
pub const EXECUTED: u8 = 0x91;
pub const FINALIZED: u8 = 0x92;
pub const TURN: u8 = 0x93;

pub const MAX_REQUEST: usize = 4 << 20;
pub const MAX_RESPONSE: usize = 32 << 20;

pub(crate) fn take<const N: usize>(buf: &mut &[u8]) -> Result<[u8; N]> {
    ensure!(buf.len() >= N, "truncated request");
    let (first, rest) = buf.split_at(N);
    *buf = rest;
    Ok(first.try_into().unwrap())
}

pub(crate) struct Frame(pub Vec<u8>);
impl Frame {
    pub fn new(kind: u8, id: u64) -> Self {
        let mut f = Self(Vec::with_capacity(128));
        f.bytes(&[0; 4]);
        f.byte(kind);
        f.num(id);
        f
    }
    pub fn byte(&mut self, x: u8) {
        self.0.push(x);
    }
    pub fn bytes(&mut self, x: &[u8]) {
        self.0.extend_from_slice(x);
    }
    pub fn count(&mut self, x: usize) {
        self.bytes(&u32::try_from(x).expect("frame count").to_le_bytes());
    }
    pub fn num(&mut self, x: u64) {
        self.bytes(&x.to_le_bytes());
    }
    pub fn blob(&mut self, x: &[u8]) {
        self.count(x.len());
        self.bytes(x);
    }
    pub fn finish(mut self) -> Vec<u8> {
        let n = u32::try_from(self.0.len() - 4).expect("frame size");
        self.0[..4].copy_from_slice(&n.to_le_bytes());
        self.0
    }
    pub fn account(&mut self, a: &Account) {
        self.num(a.nonce);
        self.bytes(&a.balance);
        self.bytes(&a.code_hash);
        self.byte(u8::from(a.multicoin));
    }
    pub fn forecast(s: &Forecast) -> Self {
        let mut f = Self::new(TURN, 0);
        f.bytes(&s.head.hash);
        f.bytes(&s.head.id);
        f.num(s.parent_time_s);
        f.num(s.parent_p_height);
        let (height, number, start) = s.parent_epoch.unwrap_or_default();
        f.num(height);
        f.num(number);
        f.bytes(&start.to_le_bytes());
        f.num(s.p_height);
        f.num(s.child_p_height);
        f.count(s.slots.len());
        for slot in &s.slots {
            f.num(slot.height);
            f.num(slot.time_ms);
            f.num(slot.slot);
            f.bytes(&slot.proposer);
        }
        f
    }
    pub fn clock(&mut self, clock: sae::gastime::GasTime) {
        self.num(clock.t.seconds);
        self.num(clock.t.fraction);
        self.num(clock.excess);
    }

    pub fn executed(item: &Executed, root: store::H256) -> Self {
        let d = &item.delta;
        let mut f = Self::new(EXECUTED, 0);
        f.byte(u8::from(item.block.backfill));
        f.clock(item.clock);
        f.blob(&item.block.raw);
        f.count(d.keys.len());
        for (pre, aw) in d.keys.iter().zip(&d.writes.accounts) {
            f.bytes(&pre.address);
            match aw.change {
                AcctChange::None => f.byte(0),
                AcctChange::Delete => f.byte(1),
                AcctChange::Set(a) => {
                    f.byte(2);
                    f.account(&a);
                }
            }
            f.byte(u8::from(aw.wipe_storage));
            f.count(aw.slots.len());
            for (slot, (_, v)) in pre.slots.iter().zip(&aw.slots) {
                f.bytes(slot);
                f.bytes(v);
            }
        }
        f.count(d.deployed.len());
        for (hash, code) in &d.deployed {
            f.bytes(hash);
            f.blob(code);
        }
        f.bytes(&root);
        f
    }

    pub fn finalized(item: &Executed) -> Self {
        let mut f = Frame::new(FINALIZED, 0);
        f.bytes(&item.block.hash.0);
        // EXECUTED already carries each signed transaction in receipt order.
        f.count(item.receipts.len());
        for tx in item.receipts.iter() {
            f.receipt(tx.status, tx.gas_used, tx.receipt.logs());
        }
        f
    }

    fn receipt(&mut self, success: bool, gas_used: u64, logs: &[alloy_primitives::Log]) {
        self.byte(u8::from(success));
        self.num(gas_used);
        self.count(logs.len());
        for log in logs {
            self.bytes(log.address.as_slice());
            self.count(log.data.topics().len());
            for topic in log.data.topics() {
                self.bytes(topic.as_slice());
            }
            self.blob(&log.data.data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_boundaries_preserve_empty_and_indexed_logs() {
        use alloy_primitives::{Address, Bytes, Log, B256};
        let logs = [
            Log::new(Address::repeat_byte(1), vec![], Bytes::new()).unwrap(),
            Log::new(
                Address::repeat_byte(2),
                vec![B256::repeat_byte(3), B256::repeat_byte(4)],
                Bytes::from_static(&[5, 0, 6]),
            )
            .unwrap(),
        ];
        let mut f = Frame(Vec::new());
        f.receipt(false, 21_000, &[]);
        f.receipt(true, 0x100000002, &logs);
        let mut expected = vec![0, 8, 82, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        expected.extend([1, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]);
        expected.extend([1; 20]);
        expected.extend([0; 8]);
        expected.extend([2; 20]);
        expected.extend([2, 0, 0, 0]);
        expected.extend([3; 32]);
        expected.extend([4; 32]);
        expected.extend([3, 0, 0, 0, 5, 0, 6]);
        assert_eq!(f.0, expected);
    }

    #[test]
    fn framing_and_truncated_keys() {
        let mut f = Frame::new(READ, 7);
        f.num(5);
        let data = f.finish();
        let mut data = data.as_slice();
        assert_eq!(
            u32::from_le_bytes(take(&mut data).unwrap()) as usize,
            data.len()
        );
        assert_eq!(take::<1>(&mut data).unwrap(), [READ]);
        assert_eq!(u64::from_le_bytes(take(&mut data).unwrap()), 7);
        assert!(take::<20>(&mut data).is_err());
        assert_eq!(u64::from_le_bytes(take(&mut data).unwrap()), 5);
    }
}
