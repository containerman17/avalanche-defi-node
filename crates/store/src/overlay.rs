//! The RAM overlay (every write since the base) and the layered view base + frozen + live.

use crate::base::{AcctRec, Probe};
use crate::frontier::Reader;
use crate::trie::{CutTrie, Source};
use crate::types::*;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcctState {
    /// fields from below (only storage changed)
    Untouched,
    Set(Account),
    Deleted,
}

#[derive(Clone, Debug)]
pub struct OvAcct {
    pub state: AcctState,
    /// storage below this layer is gone (self-destruct, or re-creation)
    pub wiped: bool,
    /// zero value = deleted slot
    pub slots: BTreeMap<H256, H256>,
    /// storage root and key count as of this layer's last block (None: not computed here)
    pub sroot: Option<(H256, u64)>,
}

impl Default for OvAcct {
    fn default() -> Self {
        OvAcct { state: AcctState::Untouched, wiped: false, slots: BTreeMap::new(), sroot: None }
    }
}

#[derive(Clone, Default, Debug)]
pub struct Overlay {
    pub accts: BTreeMap<H256, OvAcct>,
    pub codes: HashMap<H256, Arc<[u8]>>,
}

/// Base + optional frozen overlay + live overlay, newest last.
///
/// During a fold the base is a `Reader` split at the moving frontier. Every read consults the
/// same layers on both sides: spec, live, frozen, then the base side the frontier names (the
/// old file at or above it, the new file below it). Below the frontier the new file already
/// holds old + frozen; the frozen layer read over it again changes nothing, since the merge
/// applied exactly this rule (a frozen value wins and is in the new file as is, a frozen wipe
/// left no base slot of the account, a frozen delete left no record). So each read returns
/// what it returned over the old base alone (`crate::frontier`).
pub struct View<'a> {
    pub base: &'a Reader,
    pub layers: [Option<&'a Overlay>; 3], // [frozen, live, speculative layer (spec)]
    pub tries: &'a HashMap<H256, Arc<CutTrie>>,
    pub five_fields: bool,
}

impl View<'_> {
    fn top_down(&self) -> impl Iterator<Item = &Overlay> {
        self.layers.iter().rev().flatten().copied()
    }

    pub fn account(&self, k: &H256) -> Result<Option<Account>> {
        for o in self.top_down() {
            if let Some(a) = o.accts.get(k) {
                match a.state {
                    AcctState::Set(x) => return Ok(Some(x)),
                    AcctState::Deleted => return Ok(None),
                    AcctState::Untouched => {}
                }
            }
        }
        Ok(self.base.account(k)?.map(|r| r.acct))
    }

    pub fn slot(&self, a: &H256, s: &H256) -> Result<H256> {
        for o in self.top_down() {
            if let Some(x) = o.accts.get(a) {
                if let Some(v) = x.slots.get(s) {
                    return Ok(*v);
                }
                if x.wiped {
                    return Ok([0; 32]);
                }
            }
        }
        Ok(self.base.slot(a, s)?.unwrap_or([0; 32]))
    }

    pub fn code(&self, h: &H256) -> Result<Option<Arc<[u8]>>> {
        if *h == EMPTY_CODE {
            return Ok(Some(Arc::from(&[][..])));
        }
        for o in self.top_down() {
            if let Some(c) = o.codes.get(h) {
                return Ok(Some(c.clone()));
            }
        }
        Ok(self.base.code(h)?.map(Arc::from))
    }

    /// `account`, `slot` and `code` without a page fault (the node's prefetch): the
    /// overlays as above, then the base's probing read; None: not answerable without one.
    pub fn account_probe(&self, k: &H256, p: &mut Probe) -> Option<Option<Account>> {
        for o in self.top_down() {
            if let Some(a) = o.accts.get(k) {
                match a.state {
                    AcctState::Set(x) => return Some(Some(x)),
                    AcctState::Deleted => return Some(None),
                    AcctState::Untouched => {}
                }
            }
        }
        self.base.account_probe(k, p).map(|r| r.map(|r| r.acct))
    }

    pub fn slot_probe(&self, a: &H256, s: &H256, p: &mut Probe) -> Option<H256> {
        for o in self.top_down() {
            if let Some(x) = o.accts.get(a) {
                if let Some(v) = x.slots.get(s) {
                    return Some(*v);
                }
                if x.wiped {
                    return Some([0; 32]);
                }
            }
        }
        self.base.slot_probe(a, s, p).map(|v| v.unwrap_or([0; 32]))
    }

    pub fn code_probe(&self, h: &H256, p: &mut Probe) -> Option<Option<Arc<[u8]>>> {
        if *h == EMPTY_CODE {
            return Some(Some(Arc::from(&[][..])));
        }
        for o in self.top_down() {
            if let Some(c) = o.codes.get(h) {
                return Some(Some(c.clone()));
            }
        }
        self.base.code_probe(h, p).map(|c| c.map(Arc::from))
    }

    /// The account's current storage root, given its base record (if any).
    pub fn storage_root(&self, k: &H256, base: Option<&AcctRec>) -> H256 {
        if let Some(t) = self.tries.get(k) {
            return t.root();
        }
        for o in self.top_down() {
            if let Some(a) = o.accts.get(k) {
                if let Some((r, _)) = a.sroot {
                    return r;
                }
                if a.wiped {
                    return EMPTY_ROOT;
                }
            }
        }
        base.map(|r| r.storage_root).unwrap_or(EMPTY_ROOT)
    }

    /// Current slots of account a in [lo, hi), sorted, zero values dropped.
    pub fn slots_range(&self, a: &H256, lo: &H256, hi: Option<&H256>) -> Result<Vec<(H256, H256)>> {
        let mut hidden = false;
        let mut ups: Vec<&OvAcct> = Vec::new();
        for o in self.top_down() {
            if let Some(x) = o.accts.get(a) {
                ups.push(x);
                if x.wiped {
                    hidden = true;
                    break;
                }
            }
        }
        let mut cur = Vec::new();
        if !hidden {
            self.base.slots_range(a, lo, hi, &mut cur)?;
        }
        for x in ups.iter().rev() {
            let r = match hi {
                Some(h) => x.slots.range(*lo..*h),
                None => x.slots.range(*lo..),
            };
            cur = merge(cur, r);
        }
        cur.retain(|(_, v)| *v != [0; 32]);
        Ok(cur)
    }

    /// Current accounts in [lo, hi): (hash, account, base record).
    pub fn accts_range(&self, lo: &H256, hi: Option<&H256>) -> Result<Vec<(H256, Account, Option<AcctRec>)>> {
        let mut b = Vec::new();
        self.base.accts_range(lo, hi, &mut b)?;
        // key -> (state, base)
        let mut cur: Vec<(H256, Option<Account>, Option<AcctRec>)> = b.into_iter().map(|r| (r.hash, Some(r.acct), Some(r))).collect();
        for o in self.layers.iter().flatten() {
            let r = match hi {
                Some(h) => o.accts.range(*lo..*h),
                None => o.accts.range(*lo..),
            };
            let mut out = Vec::with_capacity(cur.len());
            let mut i = 0;
            for (k, x) in r {
                while i < cur.len() && cur[i].0 < *k {
                    out.push(cur[i]);
                    i += 1;
                }
                let below = if i < cur.len() && cur[i].0 == *k {
                    i += 1;
                    Some(cur[i - 1])
                } else {
                    None
                };
                let st = match x.state {
                    AcctState::Set(a) => Some(a),
                    AcctState::Deleted => None,
                    AcctState::Untouched => below.and_then(|b| b.1),
                };
                out.push((*k, st, below.and_then(|b| b.2)));
            }
            out.extend_from_slice(&cur[i..]);
            cur = out;
        }
        Ok(cur.into_iter().filter_map(|(k, a, r)| a.map(|a| (k, a, r))).collect())
    }

    pub fn storage_source<'b>(&'b self, a: &'b H256) -> StorageSrc<'b> {
        StorageSrc { v: self, a }
    }
}

fn merge<'x>(below: Vec<(H256, H256)>, up: impl Iterator<Item = (&'x H256, &'x H256)>) -> Vec<(H256, H256)> {
    let mut out = Vec::with_capacity(below.len());
    let mut i = 0;
    for (k, v) in up {
        while i < below.len() && below[i].0 < *k {
            out.push(below[i]);
            i += 1;
        }
        if i < below.len() && below[i].0 == *k {
            i += 1;
        }
        out.push((*k, *v));
    }
    out.extend_from_slice(&below[i..]);
    out
}

pub struct StorageSrc<'a> {
    v: &'a View<'a>,
    a: &'a H256,
}

impl Source for StorageSrc<'_> {
    fn range(&self, lo: &H256, hi: Option<&H256>, keys: &mut Vec<H256>, vals: &mut Vec<u8>, ends: &mut Vec<usize>) -> Result<()> {
        for (k, v) in self.v.slots_range(self.a, lo, hi)? {
            keys.push(k);
            storage_leaf(vals, &v);
            ends.push(vals.len());
        }
        Ok(())
    }
}

impl Source for View<'_> {
    fn range(&self, lo: &H256, hi: Option<&H256>, keys: &mut Vec<H256>, vals: &mut Vec<u8>, ends: &mut Vec<usize>) -> Result<()> {
        for (k, a, r) in self.accts_range(lo, hi)? {
            let root = self.storage_root(&k, r.as_ref());
            keys.push(k);
            account_leaf(vals, &a, &root, self.five_fields);
            ends.push(vals.len());
        }
        Ok(())
    }
}
