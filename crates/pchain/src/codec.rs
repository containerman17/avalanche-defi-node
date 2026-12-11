//! Parser for platformvm blocks and transactions (avalanchego linearcodec,
//! codec version 0). Type IDs follow the registration order in
//! `vms/platformvm/platform/codec.go` (v1.15.3). Every type is parsed to the
//! end; an unknown type ID or trailing bytes is an error.

use crate::{Error, NodeId, TxId};
use sha2::{Digest, Sha256};

// Block type IDs.
pub const APRICOT_PROPOSAL: u32 = 0;
pub const APRICOT_ABORT: u32 = 1;
pub const APRICOT_COMMIT: u32 = 2;
pub const APRICOT_STANDARD: u32 = 3;
pub const APRICOT_ATOMIC: u32 = 4;
pub const BANFF_PROPOSAL: u32 = 29;
pub const BANFF_ABORT: u32 = 30;
pub const BANFF_COMMIT: u32 = 31;
pub const BANFF_STANDARD: u32 = 32;

// Component type IDs.
const TRANSFER_INPUT: u32 = 5;
const TRANSFER_OUTPUT: u32 = 7;
const CREDENTIAL: u32 = 9;
const INPUT: u32 = 10;
const OUTPUT_OWNERS: u32 = 11;
const LOCK_IN: u32 = 21;
const LOCK_OUT: u32 = 22;
const SIGNER_EMPTY: u32 = 27;
const SIGNER_POP: u32 = 28;

// Transaction type IDs.
pub const ADD_VALIDATOR: u32 = 12;
pub const ADD_SUBNET_VALIDATOR: u32 = 13;
pub const ADD_DELEGATOR: u32 = 14;
pub const CREATE_CHAIN: u32 = 15;
pub const CREATE_SUBNET: u32 = 16;
pub const IMPORT: u32 = 17;
pub const EXPORT: u32 = 18;
pub const ADVANCE_TIME: u32 = 19;
pub const REWARD_VALIDATOR: u32 = 20;
pub const REMOVE_SUBNET_VALIDATOR: u32 = 23;
pub const TRANSFORM_SUBNET: u32 = 24;
pub const ADD_PERMISSIONLESS_VALIDATOR: u32 = 25;
pub const ADD_PERMISSIONLESS_DELEGATOR: u32 = 26;
pub const TRANSFER_SUBNET_OWNERSHIP: u32 = 33;
pub const BASE: u32 = 34;
pub const CONVERT_SUBNET_TO_L1: u32 = 35;
pub const REGISTER_L1_VALIDATOR: u32 = 36;
pub const SET_L1_VALIDATOR_WEIGHT: u32 = 37;
pub const INCREASE_L1_VALIDATOR_BALANCE: u32 = 38;
pub const DISABLE_L1_VALIDATOR: u32 = 39;
pub const ADD_AUTO_RENEWED_VALIDATOR: u32 = 40;
pub const SET_AUTO_RENEWED_VALIDATOR_CONFIG: u32 = 41;
pub const REWARD_AUTO_RENEWED_VALIDATOR: u32 = 42;

/// The parts of a transaction that can change the primary network set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxBody {
    /// AddValidatorTx (12) and AddDelegatorTx (14): pre-Durango only.
    Legacy { type_id: u32 },
    /// AdvanceTimeTx (19): pre-Banff only.
    AdvanceTime,
    AddPermissionlessValidator { node: NodeId, end: u64, weight: u64, subnet: [u8; 32], shares: u32 },
    AddPermissionlessDelegator { node: NodeId, end: u64, weight: u64, subnet: [u8; 32] },
    AddAutoRenewedValidator { node: NodeId, weight: u64, shares: u32, compound: u32, period: u64 },
    SetAutoRenewedValidatorConfig { tx: TxId, compound: u32, period: u64 },
    RewardValidator { tx: TxId },
    RewardAutoRenewedValidator { tx: TxId },
    /// Any other known type: no effect on the primary network set.
    Other { type_id: u32 },
}

#[derive(Debug, Clone)]
pub struct Tx {
    pub id: TxId,
    pub body: TxBody,
}

#[derive(Debug, Clone)]
pub struct Block {
    pub id: [u8; 32],
    pub type_id: u32,
    pub parent: [u8; 32],
    pub height: u64,
    /// Banff blocks only.
    pub time: Option<u64>,
    /// Decision txs (standard blocks, and the ones in a Banff proposal block).
    pub txs: Vec<Tx>,
    /// The proposal tx of a proposal block, or the tx of an atomic block.
    pub proposal: Option<Tx>,
}

struct R<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.b.len() - self.p < n {
            return Err(Error::Parse(format!("short read at {}", self.p)));
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn string(&mut self) -> Result<(), Error> {
        let n = self.u16()? as usize;
        self.take(n).map(|_| ())
    }
    fn count(&mut self) -> Result<usize, Error> {
        let n = self.u32()? as usize;
        // Every element is at least one byte, so a count beyond the rest of
        // the buffer is malformed (and must not allocate).
        if n > self.b.len() - self.p {
            return Err(Error::Parse(format!("slice length {n} too long at {}", self.p)));
        }
        Ok(n)
    }
    fn unknown(&self, what: &str, id: u32) -> Error {
        Error::Parse(format!("unknown {what} type id {id} at {}", self.p))
    }

    // secp256k1fx.OutputOwners body.
    fn owners_body(&mut self) -> Result<(), Error> {
        self.u64()?; // locktime
        self.u32()?; // threshold
        let n = self.count()?;
        for _ in 0..n {
            self.take(20)?;
        }
        Ok(())
    }
    // fx.Owner interface.
    fn owner(&mut self) -> Result<(), Error> {
        match self.u32()? {
            OUTPUT_OWNERS => self.owners_body(),
            id => Err(self.unknown("owner", id)),
        }
    }
    fn sig_indices(&mut self) -> Result<(), Error> {
        let n = self.count()?;
        for _ in 0..n {
            self.u32()?;
        }
        Ok(())
    }
    // verify.Verifiable used as subnet, disable and validator auth.
    fn auth(&mut self) -> Result<(), Error> {
        match self.u32()? {
            INPUT => self.sig_indices(),
            id => Err(self.unknown("auth", id)),
        }
    }
    // avax.TransferableOut interface; returns the amount.
    fn out(&mut self) -> Result<u64, Error> {
        match self.u32()? {
            TRANSFER_OUTPUT => {
                let amt = self.u64()?;
                self.owners_body()?;
                Ok(amt)
            }
            LOCK_OUT => {
                self.u64()?;
                match self.u32()? {
                    TRANSFER_OUTPUT => {
                        let amt = self.u64()?;
                        self.owners_body()?;
                        Ok(amt)
                    }
                    id => Err(self.unknown("locked output", id)),
                }
            }
            id => Err(self.unknown("output", id)),
        }
    }
    fn input(&mut self) -> Result<(), Error> {
        match self.u32()? {
            TRANSFER_INPUT => {
                self.u64()?;
                self.sig_indices()
            }
            LOCK_IN => {
                self.u64()?;
                match self.u32()? {
                    TRANSFER_INPUT => {
                        self.u64()?;
                        self.sig_indices()
                    }
                    id => Err(self.unknown("locked input", id)),
                }
            }
            id => Err(self.unknown("input", id)),
        }
    }
    // []*avax.TransferableOutput; returns the sum of the amounts.
    fn outputs(&mut self) -> Result<u64, Error> {
        let n = self.count()?;
        let mut sum: u64 = 0;
        for _ in 0..n {
            self.take(32)?; // asset
            sum = sum.checked_add(self.out()?).ok_or_else(|| Error::Parse("stake overflow".into()))?;
        }
        Ok(sum)
    }
    fn inputs(&mut self) -> Result<(), Error> {
        let n = self.count()?;
        for _ in 0..n {
            self.take(32 + 4 + 32)?; // utxo tx id, output index, asset
            self.input()?;
        }
        Ok(())
    }
    // avax.BaseTx.
    fn base(&mut self) -> Result<(), Error> {
        self.u32()?; // network id
        self.take(32)?; // blockchain id
        self.outputs()?;
        self.inputs()?;
        self.bytes()?; // memo
        Ok(())
    }
    // platform.Validator: node, start, end, weight.
    fn validator(&mut self) -> Result<(NodeId, u64, u64), Error> {
        let node = NodeId(self.arr()?);
        self.u64()?;
        let end = self.u64()?;
        let weight = self.u64()?;
        Ok((node, end, weight))
    }
    fn signer(&mut self) -> Result<(), Error> {
        match self.u32()? {
            SIGNER_EMPTY => Ok(()),
            SIGNER_POP => self.take(48 + 96).map(|_| ()),
            id => Err(self.unknown("signer", id)),
        }
    }
    fn pchain_owner(&mut self) -> Result<(), Error> {
        self.u32()?;
        let n = self.count()?;
        for _ in 0..n {
            self.take(20)?;
        }
        Ok(())
    }

    // The unsigned tx (interface: type id then body).
    fn unsigned(&mut self) -> Result<TxBody, Error> {
        let type_id = self.u32()?;
        let body = match type_id {
            ADD_VALIDATOR => {
                self.base()?;
                self.validator()?;
                self.outputs()?;
                self.owner()?;
                self.u32()?;
                TxBody::Legacy { type_id }
            }
            ADD_SUBNET_VALIDATOR => {
                self.base()?;
                self.validator()?;
                self.take(32)?;
                self.auth()?;
                TxBody::Other { type_id }
            }
            ADD_DELEGATOR => {
                self.base()?;
                self.validator()?;
                self.outputs()?;
                self.owner()?;
                TxBody::Legacy { type_id }
            }
            CREATE_CHAIN => {
                self.base()?;
                self.take(32)?;
                self.string()?;
                self.take(32)?;
                let n = self.count()?;
                for _ in 0..n {
                    self.take(32)?;
                }
                self.bytes()?;
                self.auth()?;
                TxBody::Other { type_id }
            }
            CREATE_SUBNET => {
                self.base()?;
                self.owner()?;
                TxBody::Other { type_id }
            }
            IMPORT => {
                self.base()?;
                self.take(32)?;
                self.inputs()?;
                TxBody::Other { type_id }
            }
            EXPORT => {
                self.base()?;
                self.take(32)?;
                self.outputs()?;
                TxBody::Other { type_id }
            }
            ADVANCE_TIME => {
                self.u64()?;
                TxBody::AdvanceTime
            }
            REWARD_VALIDATOR => TxBody::RewardValidator { tx: TxId(self.arr()?) },
            REMOVE_SUBNET_VALIDATOR => {
                self.base()?;
                self.take(20 + 32)?;
                self.auth()?;
                TxBody::Other { type_id }
            }
            TRANSFORM_SUBNET => {
                self.base()?;
                self.take(32 + 32)?;
                for _ in 0..6 {
                    self.u64()?; // supplies, consumption rates, validator stakes
                }
                self.u32()?;
                self.u32()?;
                self.u32()?;
                self.u64()?;
                self.u8()?;
                self.u32()?;
                self.auth()?;
                TxBody::Other { type_id }
            }
            ADD_PERMISSIONLESS_VALIDATOR => {
                self.base()?;
                let (node, end, weight) = self.validator()?;
                let subnet = self.arr()?;
                self.signer()?;
                self.outputs()?;
                self.owner()?;
                self.owner()?;
                let shares = self.u32()?;
                TxBody::AddPermissionlessValidator { node, end, weight, subnet, shares }
            }
            ADD_PERMISSIONLESS_DELEGATOR => {
                self.base()?;
                let (node, end, weight) = self.validator()?;
                let subnet = self.arr()?;
                self.outputs()?;
                self.owner()?;
                TxBody::AddPermissionlessDelegator { node, end, weight, subnet }
            }
            TRANSFER_SUBNET_OWNERSHIP => {
                self.base()?;
                self.take(32)?;
                self.auth()?;
                self.owner()?;
                TxBody::Other { type_id }
            }
            BASE => {
                self.base()?;
                TxBody::Other { type_id }
            }
            CONVERT_SUBNET_TO_L1 => {
                self.base()?;
                self.take(32 + 32)?;
                self.bytes()?;
                let n = self.count()?;
                for _ in 0..n {
                    self.bytes()?; // node id
                    self.u64()?;
                    self.u64()?;
                    self.take(48 + 96)?;
                    self.pchain_owner()?;
                    self.pchain_owner()?;
                }
                self.auth()?;
                TxBody::Other { type_id }
            }
            REGISTER_L1_VALIDATOR => {
                self.base()?;
                self.u64()?;
                self.take(96)?;
                self.bytes()?;
                TxBody::Other { type_id }
            }
            SET_L1_VALIDATOR_WEIGHT => {
                self.base()?;
                self.bytes()?;
                TxBody::Other { type_id }
            }
            INCREASE_L1_VALIDATOR_BALANCE => {
                self.base()?;
                self.take(32)?;
                self.u64()?;
                TxBody::Other { type_id }
            }
            DISABLE_L1_VALIDATOR => {
                self.base()?;
                self.take(32)?;
                self.auth()?;
                TxBody::Other { type_id }
            }
            ADD_AUTO_RENEWED_VALIDATOR => {
                self.base()?;
                let node = self.bytes()?;
                let node = NodeId(
                    node.try_into().map_err(|_| Error::Parse(format!("node id of {} bytes", node.len())))?,
                );
                self.signer()?;
                let weight = self.outputs()?;
                self.owner()?;
                self.owner()?;
                self.owner()?;
                let shares = self.u32()?;
                let compound = self.u32()?;
                let period = self.u64()?;
                TxBody::AddAutoRenewedValidator { node, weight, shares, compound, period }
            }
            SET_AUTO_RENEWED_VALIDATOR_CONFIG => {
                self.base()?;
                let tx = TxId(self.arr()?);
                self.auth()?;
                let compound = self.u32()?;
                let period = self.u64()?;
                TxBody::SetAutoRenewedValidatorConfig { tx, compound, period }
            }
            REWARD_AUTO_RENEWED_VALIDATOR => {
                let tx = TxId(self.arr()?);
                self.u64()?; // timestamp
                TxBody::RewardAutoRenewedValidator { tx }
            }
            id => return Err(self.unknown("transaction", id)),
        };
        Ok(body)
    }

    // platform.Tx as a struct inside a block; its ID is sha256 of the codec
    // version followed by these bytes.
    fn tx(&mut self) -> Result<Tx, Error> {
        let start = self.p;
        let body = self.unsigned()?;
        let n = self.count()?;
        for _ in 0..n {
            match self.u32()? {
                CREDENTIAL => {
                    let k = self.count()?;
                    self.take(k.checked_mul(65).ok_or_else(|| Error::Parse("credential".into()))?)?;
                }
                id => return Err(self.unknown("credential", id)),
            }
        }
        let mut h = Sha256::new();
        h.update([0u8, 0]);
        h.update(&self.b[start..self.p]);
        Ok(Tx { id: TxId(h.finalize().into()), body })
    }
    fn txs(&mut self) -> Result<Vec<Tx>, Error> {
        let n = self.count()?;
        (0..n).map(|_| self.tx()).collect()
    }
}

/// Parses a platformvm block (codec version, type ID, fields).
pub fn parse_block(bytes: &[u8]) -> Result<Block, Error> {
    let mut r = R { b: bytes, p: 0 };
    let version = r.u16()?;
    if version != 0 {
        return Err(Error::Parse(format!("codec version {version}")));
    }
    let type_id = r.u32()?;
    let mut time = None;
    let mut txs = Vec::new();
    let mut proposal = None;
    let (parent, height);
    match type_id {
        BANFF_PROPOSAL => {
            time = Some(r.u64()?);
            txs = r.txs()?;
            parent = r.arr()?;
            height = r.u64()?;
            proposal = Some(r.tx()?);
        }
        BANFF_ABORT | BANFF_COMMIT => {
            time = Some(r.u64()?);
            parent = r.arr()?;
            height = r.u64()?;
        }
        BANFF_STANDARD => {
            time = Some(r.u64()?);
            parent = r.arr()?;
            height = r.u64()?;
            txs = r.txs()?;
        }
        APRICOT_PROPOSAL | APRICOT_ATOMIC => {
            parent = r.arr()?;
            height = r.u64()?;
            proposal = Some(r.tx()?);
        }
        APRICOT_ABORT | APRICOT_COMMIT => {
            parent = r.arr()?;
            height = r.u64()?;
        }
        APRICOT_STANDARD => {
            parent = r.arr()?;
            height = r.u64()?;
            txs = r.txs()?;
        }
        id => return Err(r.unknown("block", id)),
    }
    if r.p != bytes.len() {
        return Err(Error::Parse(format!("{} trailing bytes", bytes.len() - r.p)));
    }
    Ok(Block { id: Sha256::digest(bytes).into(), type_id, parent, height, time, txs, proposal })
}
