//! Candidate writes are cumulative from the current finalized state. Rebase
//! them after every finalization. Only the executor may read this overlay.
use crate::{keccak::keccak256, overlay::Overlay, types::*, BlockWrites, Store};
use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub struct Spec {
    pub height: u64,
    pub block_hash: H256,
    pub on: u64,
    pub ov: Overlay,
    pub root: H256,
}

#[derive(Clone, Copy)]
pub struct At<'a> {
    s: &'a Store,
    spec: Option<&'a Spec>,
}

impl At<'_> {
    pub fn account(&self, addr: &Address) -> Result<Option<Account>> {
        self.account_hashed(&keccak256(addr))
    }
    pub fn account_hashed(&self, k: &H256) -> Result<Option<Account>> {
        self.s.fw.account(self.spec.and_then(|x| x.ov.accts.get(k)), k)
    }
    pub fn storage(&self, addr: &Address, slot: &H256) -> Result<H256> {
        self.storage_hashed(&keccak256(addr), &keccak256(slot))
    }
    pub fn storage_hashed(&self, a: &H256, s: &H256) -> Result<H256> {
        self.s.fw.slot(self.spec.and_then(|x| x.ov.accts.get(a)), a, s)
    }
    pub fn code(&self, code_hash: &H256) -> Result<Option<Arc<[u8]>>> {
        self.s.fw.code(self.spec.map(|x| &x.ov), code_hash)
    }
    pub fn storage_root_hashed(&self, a: &H256) -> Result<H256> {
        self.s.fw.storage_root(self.spec.and_then(|x| x.ov.accts.get(a)), a)
    }
    pub fn height(&self) -> u64 {
        self.spec.map_or(self.s.height, |x| x.height)
    }
}

impl Store {
    pub fn at<'a>(&'a self, spec: Option<&'a Spec>) -> At<'a> {
        At { s: self, spec }
    }

    pub fn spec(&self, parent: Option<&Spec>, w: &BlockWrites) -> Result<Spec> {
        if parent.is_some_and(|p| p.on != self.height)
            || parent.map_or(self.height, |p| p.height).checked_add(1) != Some(w.height)
        {
            return Err(Error::Invalid("stale or non-contiguous speculative layer".into()));
        }
        let mut ov = parent.map(|p| p.ov.clone()).unwrap_or_default();
        let root = self.fw.speculate(&mut ov, w)?;
        Ok(Spec {
            height: w.height,
            block_hash: w.block_hash,
            on: self.height,
            ov,
            root,
        })
    }
}
