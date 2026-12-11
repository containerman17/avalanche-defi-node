//! The executor's state. `Base` is the state trait step 1b implements over
//! the real state store; `Db<B>` is the block-scoped overlay of post-values
//! over a Base (the coreth storage
//! key mask, the sticky multicoin flag, EIP-158 deletion). After a block the
//! overlay IS the block's diff.
//!
//! `MapBase` is the oracle's Base: a prestate held in maps. A read outside
//! it goes to the fallback (the fetcher's RPC at the parent block, recorded),
//! and with no fallback it is a hard error (panic with the key).

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use anyhow::{bail, Result};
use exec::exec::StateDb;
use revm::state::{AccountInfo, Bytecode, EvmState};
use revm::{Database, DatabaseCommit};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;

/// extstate normalizeStateKey: key[0] &^= 0x01 (bit 248 cleared).
pub fn mask(slot: U256) -> U256 {
    let bit: U256 = U256::from(1u8) << 248;
    slot & !bit
}

pub trait Base {
    /// The account and its multicoin flag; None = absent.
    fn account(&self, a: Address) -> Option<(AccountInfo, bool)>;
    /// `slot` is already masked.
    fn storage(&self, a: Address, slot: U256) -> U256;
    fn code(&self, h: B256) -> Option<Bytecode>;
    fn block_hash(&self, n: u64) -> B256;
}

/// A plain account as the oracle stores it.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Acct {
    pub balance: U256,
    pub nonce: u64,
    pub code: Bytes,
}

impl Acct {
    pub fn code_hash(&self) -> B256 {
        if self.code.is_empty() {
            revm::primitives::KECCAK_EMPTY
        } else {
            keccak256(&self.code)
        }
    }
    pub fn is_empty(&self) -> bool {
        self.balance.is_zero() && self.nonce == 0 && self.code.is_empty()
    }
}

/// What the fallback is asked for.
pub enum Miss {
    Account(Address),
    Slot(Address, U256),
    BlockHash(u64),
}

pub enum Got {
    Account(Acct),
    Slot(U256),
    BlockHash(B256),
}

#[derive(Default, Clone, Debug)]
pub struct Prestate {
    /// None = the account is absent (empty).
    pub accounts: BTreeMap<Address, Acct>,
    /// Keyed by masked slot.
    pub storage: BTreeMap<(Address, U256), U256>,
    pub block_hashes: BTreeMap<u64, B256>,
}

pub struct MapBase<'f> {
    pub pre: RefCell<Prestate>,
    code: RefCell<HashMap<B256, Bytecode>>,
    /// code hash per account read
    hashes: RefCell<HashMap<Address, B256>>,
    /// Reads served by the fallback, to be recorded.
    pub fetched: RefCell<Prestate>,
    fallback: Option<Box<dyn Fn(Miss) -> Got + 'f>>,
}

impl<'f> MapBase<'f> {
    pub fn new(pre: Prestate, fallback: Option<Box<dyn Fn(Miss) -> Got + 'f>>) -> MapBase<'f> {
        let (mut code, mut hashes) = (HashMap::new(), HashMap::new());
        for (k, a) in &pre.accounts {
            if !a.code.is_empty() {
                let h = a.code_hash();
                code.insert(h, Bytecode::new_raw(a.code.clone()));
                hashes.insert(*k, h);
            }
        }
        MapBase { pre: RefCell::new(pre), code: RefCell::new(code), hashes: RefCell::new(hashes), fetched: RefCell::new(Prestate::default()), fallback }
    }

    fn acct(&self, a: Address) -> Acct {
        if let Some(x) = self.pre.borrow().accounts.get(&a) {
            return x.clone();
        }
        let Some(f) = &self.fallback else {
            panic!("prestate miss: account {a}");
        };
        let Got::Account(x) = f(Miss::Account(a)) else { unreachable!() };
        if !x.code.is_empty() {
            self.code.borrow_mut().insert(x.code_hash(), Bytecode::new_raw(x.code.clone()));
        }
        self.pre.borrow_mut().accounts.insert(a, x.clone());
        self.fetched.borrow_mut().accounts.insert(a, x.clone());
        x
    }
}

impl Base for MapBase<'_> {
    fn account(&self, a: Address) -> Option<(AccountInfo, bool)> {
        let x = self.acct(a);
        if x.is_empty() {
            return None;
        }
        // like the node's base: the code hash is stored and the analysed code cached
        // (hashing and analysing on every load was most of `sae bench`'s time)
        let code_hash = *self.hashes.borrow_mut().entry(a).or_insert_with(|| x.code_hash());
        let code = if x.code.is_empty() { None } else { self.code.borrow().get(&code_hash).cloned() };
        Some((AccountInfo { balance: x.balance, nonce: x.nonce, code_hash, code, ..Default::default() }, false))
    }

    fn storage(&self, a: Address, slot: U256) -> U256 {
        if let Some(v) = self.pre.borrow().storage.get(&(a, slot)) {
            return *v;
        }
        let Some(f) = &self.fallback else {
            panic!("prestate miss: storage {a} {slot:#x}");
        };
        let Got::Slot(v) = f(Miss::Slot(a, slot)) else { unreachable!() };
        self.pre.borrow_mut().storage.insert((a, slot), v);
        self.fetched.borrow_mut().storage.insert((a, slot), v);
        v
    }

    fn code(&self, h: B256) -> Option<Bytecode> {
        self.code.borrow().get(&h).cloned()
    }

    fn block_hash(&self, n: u64) -> B256 {
        if let Some(v) = self.pre.borrow().block_hashes.get(&n) {
            return *v;
        }
        let Some(f) = &self.fallback else {
            panic!("prestate miss: block hash {n}");
        };
        let Got::BlockHash(v) = f(Miss::BlockHash(n)) else { unreachable!() };
        self.pre.borrow_mut().block_hashes.insert(n, v);
        self.fetched.borrow_mut().block_hashes.insert(n, v);
        v
    }
}

/// One change set: what one tx (or the block-level writes around the txs) left written,
/// with post values. A slot write comes after the wipe of its account in the same set.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Change {
    /// post value of each written account (None = deleted or absent)
    pub accts: Vec<(Address, Option<(AccountInfo, bool)>)>,
    /// accounts whose storage was cleared (self-destruct, delete, create)
    pub wiped: Vec<Address>,
    /// written slots (masked) with their post values
    pub slots: Vec<(Address, U256, U256)>,
    /// the same slots with their values before the set (revm's original value at the first
    /// write of the set), in `slots` order
    pub pre: Vec<U256>,
}

/// The keys written since the last cut (only under `Db::record_changes`).
#[derive(Default)]
struct Cur {
    on: bool,
    accts: HashSet<Address>,
    wiped: HashSet<Address>,
    slots: HashSet<(Address, U256)>,
    pre: HashMap<(Address, U256), U256>,
}

pub struct Db<B> {
    pub base: B,
    cur: Cur,
    /// Finished change sets, in order (`cut`, `StateDb::tx_boundary`).
    pub sets: Vec<Change>,
    /// Post-values this block; None = deleted.
    acct: HashMap<Address, Option<(AccountInfo, bool)>>,
    /// Accounts whose storage was cleared this block (delete or create).
    wiped: HashSet<Address>,
    slots: HashMap<(Address, U256), U256>,
    code: HashMap<B256, Bytecode>,
}

impl<B: Base> Db<B> {
    pub fn new(base: B) -> Self {
        Db { base, cur: Cur::default(), sets: Vec::new(), acct: HashMap::new(), wiped: HashSet::new(), slots: HashMap::new(), code: HashMap::new() }
    }

    /// From now on every write is also noted for the change sets.
    pub fn record_changes(&mut self) {
        self.cur.on = true;
    }

    /// Closes the current change set (the keys written since the last cut, with their
    /// present post values) and appends it to `sets`.
    pub fn cut(&mut self) {
        if !self.cur.on {
            return;
        }
        let cur = std::mem::replace(&mut self.cur, Cur { on: true, ..Default::default() });
        let mut c = Change::default();
        c.accts = cur.accts.into_iter().map(|a| (a, self.acct.get(&a).cloned().flatten())).collect();
        c.wiped = cur.wiped.into_iter().collect();
        c.slots = cur.slots.into_iter().map(|(a, k)| (a, k, self.slots.get(&(a, k)).copied().unwrap_or_default())).collect();
        c.accts.sort_by_key(|x| x.0);
        c.wiped.sort();
        c.slots.sort();
        c.pre = c.slots.iter().map(|(a, k, _)| cur.pre.get(&(*a, *k)).copied().unwrap_or_default()).collect();
        self.sets.push(c);
    }

    fn load(&self, a: Address) -> Option<(AccountInfo, bool)> {
        match self.acct.get(&a) {
            Some(v) => v.clone(),
            None => self.base.account(a),
        }
    }

    fn delete(&mut self, a: Address) {
        self.acct.insert(a, None);
        self.wiped.insert(a);
        self.slots.retain(|(x, _), _| *x != a);
        if self.cur.on {
            self.cur.accts.insert(a);
            self.cur.wiped.insert(a);
            self.cur.slots.retain(|(x, _)| *x != a);
        }
    }

    pub fn balance(&self, a: Address) -> U256 {
        self.load(a).map_or(U256::ZERO, |(i, _)| i.balance)
    }

    /// hook.Op.ApplyTo (hook/hook.go:186-213): every burner's balance is
    /// checked first; then per burner nonce+1 (unless MaxUint64) and
    /// SubBalance; then the mints. An empty result is deleted at commit
    /// (EIP-158, StateDB.Commit(deleteEmptyObjects=true)).
    pub fn apply_op(&mut self, op: &crate::atomic::Op) -> Result<()> {
        for (a, (amt, _)) in &op.burn {
            let b = self.balance(*a);
            if b < *amt {
                bail!("op burn from {a}: balance {b} below {amt}");
            }
        }
        for (a, (amt, _)) in &op.burn {
            let (mut info, multi) = self.load(*a).unwrap_or_default();
            if info.nonce < u64::MAX {
                info.nonce += 1;
            }
            info.balance -= *amt;
            self.put(*a, info, multi);
        }
        for (a, amt) in &op.mint {
            let (mut info, multi) = self.load(*a).unwrap_or_default();
            info.balance += *amt;
            self.put(*a, info, multi);
        }
        Ok(())
    }

    fn put(&mut self, a: Address, info: AccountInfo, multi: bool) {
        if info.is_empty() && !multi {
            if self.load(a).is_some() {
                self.delete(a);
            }
            return;
        }
        self.acct.insert(a, Some((info, multi)));
        if self.cur.on {
            self.cur.accts.insert(a);
        }
    }

    /// The overlay: touched accounts with their multicoin flag (None =
    /// deleted; a deleted and re-created account has the flag cleared),
    /// wiped accounts, written slots (masked).
    pub fn touched(&self) -> (Vec<(Address, Option<(AccountInfo, bool)>)>, Vec<Address>, Vec<(Address, U256, U256)>) {
        let a = self.acct.iter().map(|(a, v)| (*a, v.clone())).collect();
        let w = self.wiped.iter().copied().collect();
        let s = self.slots.iter().map(|((a, k), v)| (*a, *k, *v)).collect();
        (a, w, s)
    }

    pub fn code_of(&self, h: B256) -> Option<Bytecode> {
        self.code.get(&h).cloned().or_else(|| self.base.code(h))
    }

    /// The post value of a slot as the overlay sees it.
    pub fn post_storage(&self, a: Address, k: U256) -> U256 {
        if let Some(v) = self.slots.get(&(a, k)) {
            return *v;
        }
        if self.wiped.contains(&a) {
            return U256::ZERO;
        }
        self.base.storage(a, k)
    }
}

impl<B: Base> Database for Db<B> {
    type Error = Infallible;
    fn basic(&mut self, a: Address) -> Result<Option<AccountInfo>, Infallible> {
        Ok(self.load(a).map(|(mut i, _)| {
            if i.code.is_none() && !i.is_empty_code_hash() {
                i.code = self.code.get(&i.code_hash).cloned().or_else(|| self.base.code(i.code_hash));
            }
            i
        }))
    }
    fn code_by_hash(&mut self, h: B256) -> Result<Bytecode, Infallible> {
        Ok(self.code.get(&h).cloned().or_else(|| self.base.code(h)).unwrap_or_default())
    }
    fn storage(&mut self, a: Address, slot: U256) -> Result<U256, Infallible> {
        let k = mask(slot);
        if let Some(v) = self.slots.get(&(a, k)) {
            return Ok(*v);
        }
        if self.wiped.contains(&a) {
            return Ok(U256::ZERO);
        }
        Ok(self.base.storage(a, k))
    }
    fn block_hash(&mut self, n: u64) -> Result<B256, Infallible> {
        Ok(self.base.block_hash(n))
    }
}

impl<B: Base> DatabaseCommit for Db<B> {
    /// A touched account is deleted when self-destructed or EIP-158 empty
    /// (unless multicoin), else its info and changed slots are the
    /// post-values; a created account starts with empty storage.
    fn commit(&mut self, state: EvmState) {
        for (a, acc) in state {
            if !acc.is_touched() {
                continue;
            }
            let multi = self.load(a).map_or(false, |(_, m)| m);
            if acc.is_selfdestructed() || (acc.is_empty() && !multi) {
                self.delete(a);
                continue;
            }
            if acc.is_created() {
                self.wiped.insert(a);
                self.slots.retain(|(x, _), _| *x != a);
                if self.cur.on {
                    self.cur.wiped.insert(a);
                    self.cur.slots.retain(|(x, _)| *x != a);
                }
            }
            let mut info = acc.info;
            if let Some(c) = info.code.take() {
                if !c.is_empty() && self.base.code(info.code_hash).is_none() {
                    self.code.entry(info.code_hash).or_insert(c);
                }
            }
            for (k, slot) in acc.storage {
                if slot.is_changed() {
                    self.slots.insert((a, mask(k)), slot.present_value);
                    if self.cur.on {
                        self.cur.slots.insert((a, mask(k)));
                        self.cur.pre.entry((a, mask(k))).or_insert(slot.original_value);
                    }
                }
            }
            self.acct.insert(a, Some((info, multi)));
            if self.cur.on {
                self.cur.accts.insert(a);
            }
        }
    }
}

impl<B: Base> StateDb for Db<B> {
    fn set_block_hash(&mut self, _number: u64, _hash: B256) {}
    fn forget(&mut self, addr: Address) {
        self.delete(addr);
    }
    fn tx_boundary(&mut self) {
        self.cut();
    }
}

#[cfg(test)]
mod multicoin_tests {
    use super::*;
    use revm::state::{Account, AccountStatus, EvmState};

    /// A base with one multicoin account.
    struct One(Address);
    impl Base for One {
        fn account(&self, a: Address) -> Option<(AccountInfo, bool)> {
            (a == self.0).then(|| (AccountInfo { balance: U256::from(5), nonce: 1, ..Default::default() }, true))
        }
        fn storage(&self, _: Address, _: U256) -> U256 {
            U256::ZERO
        }
        fn code(&self, _: B256) -> Option<Bytecode> {
            None
        }
        fn block_hash(&self, _: u64) -> B256 {
            B256::ZERO
        }
    }

    fn touch(db: &mut Db<One>, a: Address, info: AccountInfo, status: AccountStatus) {
        let mut acc = Account::from(info);
        acc.status = status | AccountStatus::Touched;
        let mut st = EvmState::default();
        st.insert(a, acc);
        db.commit(st);
    }

    fn flag(db: &Db<One>, a: Address) -> Option<bool> {
        db.touched().0.into_iter().find(|(x, _)| *x == a).and_then(|(_, v)| v.map(|(_, m)| m))
    }

    #[test]
    fn touched_keeps_the_flag() {
        let a = Address::repeat_byte(7);
        let mut db = Db::new(One(a));
        touch(&mut db, a, AccountInfo { balance: U256::from(9), nonce: 1, ..Default::default() }, AccountStatus::empty());
        assert_eq!(flag(&db, a), Some(true));
        // An empty multicoin account is kept (not EIP-158 deleted).
        touch(&mut db, a, AccountInfo::default(), AccountStatus::empty());
        assert_eq!(flag(&db, a), Some(true));
    }

    #[test]
    fn change_sets_per_cut() {
        let (a, b) = (Address::repeat_byte(7), Address::repeat_byte(8));
        let mut db = Db::new(One(a));
        db.record_changes();
        // set 0: b created with slot 1 = 5
        let mut acc = Account::from(AccountInfo { balance: U256::from(1), ..Default::default() });
        acc.status = AccountStatus::Touched | AccountStatus::Created;
        acc.storage.insert(U256::from(1), revm::state::EvmStorageSlot::new_changed(U256::ZERO, U256::from(5), Default::default()));
        let mut st = EvmState::default();
        st.insert(b, acc);
        db.commit(st);
        db.cut();
        // set 1: a self-destructed
        touch(&mut db, a, AccountInfo::default(), AccountStatus::SelfDestructed);
        db.cut();
        // set 2: nothing
        db.cut();
        assert_eq!(db.sets.len(), 3);
        assert_eq!(db.sets[0].wiped, vec![b]);
        assert_eq!(db.sets[0].slots, vec![(b, U256::from(1), U256::from(5))]);
        assert_eq!(db.sets[0].accts.len(), 1);
        assert_eq!(db.sets[1].accts, vec![(a, None)]);
        assert_eq!(db.sets[1].wiped, vec![a]);
        assert_eq!(db.sets[2], Change::default());
    }

    #[test]
    fn delete_and_recreate_clears_the_flag() {
        let a = Address::repeat_byte(7);
        let mut db = Db::new(One(a));
        touch(&mut db, a, AccountInfo { balance: U256::from(5), nonce: 1, ..Default::default() }, AccountStatus::SelfDestructed);
        assert!(db.touched().0.iter().any(|(x, v)| *x == a && v.is_none()));
        touch(&mut db, a, AccountInfo { balance: U256::from(3), nonce: 1, ..Default::default() }, AccountStatus::Created);
        assert_eq!(flag(&db, a), Some(false));
    }
}
