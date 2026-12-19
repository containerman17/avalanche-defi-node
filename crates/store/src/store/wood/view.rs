use super::{code::Codes, decode_account, decode_slot, slot_key, Block};
use crate::{corrupt, keccak::keccak256, Account, Address, Error, Result, EMPTY_ROOT, H256};
use firewood::api::ArcDynDbView;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::sync::{Arc, RwLock};

/// A pinned finalized trie. No speculative layer or writer lock is involved.
#[derive(Clone)]
pub struct View {
    pub(super) block: Block,
    pub(super) trie: ArcDynDbView,
    pub(super) codes: Arc<Codes>,
    pub(super) pending: Arc<HashMap<H256, Arc<[u8]>>>,
    // Reopening for write could recycle disk pages still pinned by this view.
    pub(super) _lock: Arc<File>,
}

impl View {
    pub fn height(&self) -> u64 {
        self.block.height
    }
    pub fn block_hash(&self) -> H256 {
        self.block.hash
    }
    pub fn root(&self) -> H256 {
        self.block.root
    }

    pub fn account(&self, addr: &Address) -> Result<Option<Account>> {
        self.account_hashed(&keccak256(addr))
    }

    pub fn account_hashed(&self, key: &H256) -> Result<Option<Account>> {
        self.trie
            .val(key)?
            .as_deref()
            .map(|b| decode_account(b).map(|(a, _)| a))
            .transpose()
    }

    pub fn storage_root_hashed(&self, key: &H256) -> Result<H256> {
        let account = self.trie.val(key)?;
        Ok(account
            .as_deref()
            .map(decode_account)
            .transpose()?
            .map_or(EMPTY_ROOT, |(_, root)| root))
    }

    /// The caller supplies the C-Chain slot after EVM key normalization.
    pub fn storage(&self, addr: &Address, slot: &H256) -> Result<H256> {
        self.storage_hashed(&keccak256(addr), &keccak256(slot))
    }

    pub fn storage_hashed(&self, owner: &H256, slot: &H256) -> Result<H256> {
        self.trie
            .val(&slot_key(owner, slot))?
            .as_deref()
            .map_or(Ok([0; 32]), decode_slot)
    }

    pub fn code(&self, hash: &H256) -> Result<Option<Arc<[u8]>>> {
        if let Some(code) = self.pending.get(hash) {
            return Ok(Some(code.clone()));
        }
        self.codes.get(hash, self.block.delta_len)
    }

    fn scan(&self, prefix: &[u8], mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        if prefix.len() > 32 {
            return Err(Error::Invalid("owner prefix exceeds 32 bytes".into()));
        }
        let mut start = [0; 32];
        start[..prefix.len()].copy_from_slice(prefix);
        for item in self.trie.iter_option(Some(&start))? {
            let (k, v) = item.map_err(|e| Error::Corrupt(format!("Firewood scan: {e}")))?;
            if !k.starts_with(prefix) {
                break;
            }
            if !matches!(k.len(), 32 | 64) {
                return corrupt("invalid Firewood key");
            }
            visit(&k, &v)?;
        }
        Ok(())
    }

    /// The prefix selects leading bytes of the owner's address hash.
    pub fn for_each_account(&self, prefix: &[u8], mut visit: impl FnMut(&H256, &Account) -> Result<()>) -> Result<()> {
        self.scan(prefix, |k, v| {
            if k.len() == 32 {
                visit(k.try_into().unwrap(), &decode_account(v)?.0)?;
            }
            Ok(())
        })
    }

    pub fn for_each_slot(&self, prefix: &[u8], mut visit: impl FnMut(&H256, &H256, &H256) -> Result<()>) -> Result<()> {
        self.scan(prefix, |k, v| {
            if k.len() == 64 {
                visit(k[..32].try_into().unwrap(), k[32..].try_into().unwrap(), &decode_slot(v)?)?;
            }
            Ok(())
        })
    }

    /// Never hold the bytecode index lock across a client callback.
    pub fn for_each_code_hash(&self, mut visit: impl FnMut(&H256) -> Result<()>) -> Result<()> {
        for h in self.codes.hashes(self.block.delta_len).iter().chain(self.pending.keys()) {
            visit(h)?;
        }
        Ok(())
    }
}

/// Keep this handle outside the execution lock. A requested height is never
/// silently substituted, even when two consecutive blocks have the same root.
#[derive(Clone)]
pub struct Finalized {
    views: Arc<RwLock<VecDeque<View>>>,
    capacity: usize,
}

impl Finalized {
    pub(super) fn new(capacity: usize, view: View) -> Self {
        Self { views: Arc::new(RwLock::new(VecDeque::from([view]))), capacity }
    }

    pub(super) fn publish(&self, view: View) {
        let mut q = self.views.write().unwrap();
        if q.len() == self.capacity {
            q.pop_front();
        }
        q.push_back(view);
    }

    pub(super) fn committed(&self, view: View) {
        *self.views.write().unwrap().back_mut().unwrap() = view;
    }

    pub fn latest(&self) -> View {
        self.views.read().unwrap().back().unwrap().clone()
    }

    pub fn oldest(&self) -> u64 {
        self.views.read().unwrap().front().unwrap().height()
    }

    pub fn get(&self, height: u64) -> Option<View> {
        let q = self.views.read().unwrap();
        let offset = height.checked_sub(q.front()?.height())?;
        q.get(usize::try_from(offset).ok()?).cloned()
    }
}
