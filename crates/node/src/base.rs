//! sae's `Base` (the executor's state trait) over the store.

use alloy_primitives::{Address, Bytes, B256, U256};
use revm::state::{AccountInfo, Bytecode};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use store::Store;

/// Block hashes for BLOCKHASH: known ones first, then the fallback (block source).
pub struct Hashes<'s> {
    pub known: RefCell<BTreeMap<u64, B256>>,
    pub fallback: Box<dyn Fn(u64) -> anyhow::Result<B256> + 's>,
}

impl Hashes<'_> {
    pub fn get(&self, n: u64) -> anyhow::Result<B256> {
        if let Some(h) = self.known.borrow().get(&n) {
            return Ok(*h);
        }
        let h = (self.fallback)(n)?;
        self.known.borrow_mut().insert(n, h);
        Ok(h)
    }
    pub fn put(&self, n: u64, h: B256) {
        let mut k = self.known.borrow_mut();
        k.insert(n, h);
        while k.len() > 512 {
            k.pop_first();
        }
    }
}

/// The process-wide analysed code by hash, shared by every `StoreBase` once `share_codes` ran
/// (the search's many short EVM runs on many threads; off by default: the node's own runs keep
/// their per-run cache).
static SHARED_CODES: std::sync::OnceLock<std::sync::RwLock<HashMap<B256, Bytecode>>> = std::sync::OnceLock::new();

/// Turn the process-wide code cache on.
pub fn share_codes() {
    SHARED_CODES.get_or_init(Default::default);
}

/// The process-wide code cache: (codes, bytes of their padded code); (0, 0) when off.
pub fn shared_codes_stats() -> (usize, usize) {
    SHARED_CODES.get().map_or((0, 0), |m| {
        let m = m.read().unwrap();
        (m.len(), m.values().map(|b| b.bytes_slice().len()).sum())
    })
}

/// Analyzed code by hash, kept across blocks (bounded).
#[derive(Default)]
pub struct CodeCache(pub RefCell<HashMap<B256, Bytecode>>);

/// State reads: the store (persisted state, or its head layer when one is set) or the
/// store at a given layer (`store::At`).
pub trait Reads {
    fn account(&self, a: &store::Address) -> store::Result<Option<store::Account>>;
    fn storage(&self, a: &store::Address, slot: &store::H256) -> store::Result<store::H256>;
    fn code(&self, h: &store::H256) -> store::Result<Option<std::sync::Arc<[u8]>>>;
}

impl Reads for Store {
    fn account(&self, a: &store::Address) -> store::Result<Option<store::Account>> {
        Store::account(self, a)
    }
    fn storage(&self, a: &store::Address, slot: &store::H256) -> store::Result<store::H256> {
        Store::storage(self, a, slot)
    }
    fn code(&self, h: &store::H256) -> store::Result<Option<std::sync::Arc<[u8]>>> {
        Store::code(self, h)
    }
}

impl Reads for store::At<'_> {
    fn account(&self, a: &store::Address) -> store::Result<Option<store::Account>> {
        store::At::account(self, a)
    }
    fn storage(&self, a: &store::Address, slot: &store::H256) -> store::Result<store::H256> {
        store::At::storage(self, a, slot)
    }
    fn code(&self, h: &store::H256) -> store::Result<Option<std::sync::Arc<[u8]>>> {
        store::At::code(self, h)
    }
}

/// One block's view of the store. A store read error or a missing block hash panics
/// (the caller turns the panic into a hard stop): the trait has no error path.
pub struct StoreBase<'a, R: Reads + ?Sized = Store> {
    pub store: &'a R,
    pub hashes: &'a Hashes<'a>,
    pub codes: &'a CodeCache,
}

pub fn info_of(a: &store::Account) -> AccountInfo {
    AccountInfo { balance: U256::from_be_bytes(a.balance), nonce: a.nonce, code_hash: B256::from(a.code_hash), code: None, ..Default::default() }
}

impl<R: Reads + ?Sized> sae::state::Base for StoreBase<'_, R> {
    fn account(&self, a: Address) -> Option<(AccountInfo, bool)> {
        let x = self.store.account(&a.0 .0).unwrap_or_else(|e| panic!("store read account {a}: {e}"));
        x.map(|x| (info_of(&x), x.multicoin))
    }

    fn storage(&self, a: Address, slot: U256) -> U256 {
        let v = self.store.storage(&a.0 .0, &slot.to_be_bytes::<32>()).unwrap_or_else(|e| panic!("store read slot {a} {slot:#x}: {e}"));
        U256::from_be_bytes(v)
    }

    fn code(&self, h: B256) -> Option<Bytecode> {
        if let Some(c) = self.codes.0.borrow().get(&h) {
            return Some(c.clone());
        }
        // the process-wide analysed code (code by hash never changes: any thread, any state)
        let shared = SHARED_CODES.get().and_then(|m| m.read().unwrap().get(&h).cloned());
        let b = match shared {
            Some(b) => b,
            None => {
                let c = self.store.code(&h.0).unwrap_or_else(|e| panic!("store read code {h}: {e}"))?;
                let b = Bytecode::new_raw(Bytes::copy_from_slice(&c));
                if let Some(m) = SHARED_CODES.get() {
                    let mut m = m.write().unwrap();
                    if m.len() > 50_000 {
                        m.clear();
                    }
                    m.insert(h, b.clone());
                }
                b
            }
        };
        let mut m = self.codes.0.borrow_mut();
        if m.len() > 20_000 {
            m.clear();
        }
        m.insert(h, b.clone());
        Some(b)
    }

    fn block_hash(&self, n: u64) -> B256 {
        self.hashes.get(n).unwrap_or_else(|e| panic!("block hash {n}: {e:#}"))
    }
}
