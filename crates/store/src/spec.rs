//! Speculative layers: a block's writes on top of the store (and of earlier layers) kept
//! in RAM, with the state root computed without changing the store. The store itself is
//! written only by `apply_block` (the persist step); a layer is rebuilt (`spec` again) on
//! top of the new store after a persist, because its trie deltas index the store's tries.
//!
//! A layer holds, cumulative from the store's height to its own block:
//! - `ov`: every account, slot and code written (absolute values, as the store's overlay,
//!   so a read through store + layer is correct even after the store took some of the
//!   same blocks),
//! - the changed cut-trie positions and memos of the account trie and of every storage
//!   trie that has a cut trie in the store (`trie::Delta`), updated by the same code as the
//!   store's own tries (`trie::update_keys_in`),
//! - the root after its block.
//!
//! Roots do not depend on how a trie is cut, so a layer skips the epoch re-cuts and folds
//! of the store; the persist step does them as before.

use crate::keccak::keccak256;
use crate::node::Hasher;
use crate::overlay::{AcctState, OvAcct, Overlay, View};
use crate::store::{no_tries, Store};
use crate::trie::{update_keys_in, Delta, Over};
use crate::types::*;
use crate::writes::{AcctChange, BlockWrites};
use rayon::prelude::*;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub struct Spec {
    /// the block this layer ends with
    pub height: u64,
    pub block_hash: H256,
    /// the store height the deltas were built on
    pub on: u64,
    pub ov: Overlay,
    acct: Delta,
    tries: HashMap<H256, Delta>,
    pub root: H256,
    /// false: a state-only layer (`Store::spec_state`): the reads see its writes, but its
    /// storage roots, trie deltas and root are not computed; no layer can be built on it
    pub rooted: bool,
}

/// Reads of the store at a layer (None: the persisted state).
#[derive(Clone, Copy)]
pub struct At<'a> {
    s: &'a Store,
    spec: Option<&'a Spec>,
}

impl<'a> At<'a> {
    fn view(&self) -> View<'a> {
        let s = self.s;
        // with a layer, storage roots come from the overlays (a layer's updated trie is a
        // delta, not in `tries`): every storage update sets the overlay's sroot
        let tries = if self.spec.is_some() { no_tries() } else { &s.tries };
        View { base: s.backend.flat(), layers: [s.frozen.as_deref(), Some(&s.live), self.spec.map(|x| &x.ov)], tries, five_fields: s.cfg.five_fields }
    }
    pub fn account(&self, addr: &Address) -> Result<Option<Account>> {
        self.account_hashed(&keccak256(addr))
    }
    pub fn account_hashed(&self, k: &H256) -> Result<Option<Account>> {
        if let Some(f) = self.s.wood() { return f.account(self.spec.and_then(|x| x.ov.accts.get(k)), k); }
        self.view().account(k)
    }
    pub fn storage(&self, addr: &Address, slot: &H256) -> Result<H256> {
        self.storage_hashed(&keccak256(addr), &keccak256(slot))
    }
    pub fn storage_hashed(&self, a: &H256, s: &H256) -> Result<H256> {
        if let Some(f) = self.s.wood() { return f.slot(self.spec.and_then(|x| x.ov.accts.get(a)), a, s); }
        self.view().slot(a, s)
    }
    pub fn code(&self, code_hash: &H256) -> Result<Option<Arc<[u8]>>> {
        if let Some(f) = self.s.wood() { return f.code(self.spec.map(|x| &x.ov), code_hash); }
        self.view().code(code_hash)
    }
    pub fn storage_root_hashed(&self, a: &H256) -> Result<H256> {
        if let Some(f) = self.s.wood() { return f.storage_root(self.spec.and_then(|x| x.ov.accts.get(a)), a); }
        let v = self.view();
        if v.account(a)?.is_none() {
            return Ok(EMPTY_ROOT);
        }
        let r = self.s.backend.flat().account(a)?;
        Ok(v.storage_root(a, r.as_ref()))
    }
    /// Probing reads (no page fault; `crate::base::Probe`): None when the answer needs a
    /// page that is not in the page cache (named in p) or cannot be probed.
    pub fn account_probe(&self, addr: &Address, p: &mut crate::base::Probe) -> Option<Option<Account>> {
        self.s.flat_base()?;
        self.view().account_probe(&keccak256(addr), p)
    }
    pub fn storage_probe(&self, addr: &Address, slot: &H256, p: &mut crate::base::Probe) -> Option<H256> {
        self.s.flat_base()?;
        self.view().slot_probe(&keccak256(addr), &keccak256(slot), p)
    }
    pub fn code_probe(&self, code_hash: &H256, p: &mut crate::base::Probe) -> Option<Option<Arc<[u8]>>> {
        self.s.flat_base()?;
        self.view().code_probe(code_hash, p)
    }
    /// The height these reads are at.
    pub fn height(&self) -> u64 {
        self.spec.map_or(self.s.height, |x| x.height)
    }
}

impl Store {
    /// Reads at a layer (None: the persisted state, without the head).
    pub fn at<'a>(&'a self, spec: Option<&'a Spec>) -> At<'a> {
        At { s: self, spec }
    }

    /// The layer the public reads (`account`, `storage`, `code`, ...) see; None = the
    /// persisted state. The block loop sets it to the head of the chain it follows.
    pub fn set_head(&mut self, head: Option<Arc<Spec>>) {
        self.head = head;
    }

    pub fn head(&self) -> Option<&Arc<Spec>> {
        self.head.as_ref()
    }

    /// The height the public reads are at (the head's, else the persisted height).
    pub fn view_height(&self) -> u64 {
        self.head.as_ref().map_or(self.height, |h| h.height)
    }

    /// The head layer's block hash (None: the reads are at the persisted state).
    pub fn view_hash(&self) -> Option<H256> {
        self.head.as_ref().map(|h| h.block_hash)
    }

    /// Block `w` on top of `parent` (None: on the persisted state) as a new layer, with
    /// its state root. The store does not change. Mirrors `apply_inner` step by step.
    pub fn spec(&self, parent: Option<&Spec>, w: &BlockWrites) -> Result<Spec> {
        self.spec_in(parent, w, true)
    }

    /// Block `w` on top of `parent` as a state-only layer: the writes are visible to reads
    /// (accounts, slots, codes), nothing is hashed. For the search right after execution;
    /// the block loop builds the rooted layer (`spec`) after it. Storage roots read through
    /// it are the parent's for the accounts this block wrote slots of.
    pub fn spec_state(&self, parent: Option<&Spec>, w: &BlockWrites) -> Result<Spec> {
        self.spec_in(parent, w, false)
    }

    fn spec_in(&self, parent: Option<&Spec>, w: &BlockWrites, roots: bool) -> Result<Spec> {
        if parent.is_some_and(|p| !p.rooted) {
            return Err(Error::Invalid(format!("layer block {} on a state-only parent", w.height)));
        }
        let below = parent.map_or(self.height, |p| p.height);
        if w.height != below + 1 {
            return Err(Error::Invalid(format!("layer block {} after {below}", w.height)));
        }
        if let Some(p) = parent {
            if p.on != self.height {
                return Err(Error::Invalid(format!("parent layer {} was built on store height {}, the store is at {}", p.height, p.on, self.height)));
            }
        }
        if let Some(fw) = self.wood() {
            let mut ov = parent.map(|p| p.ov.clone()).unwrap_or_default();
            let root = fw.speculate(&mut ov, w, roots)?;
            return Ok(Spec { height: w.height, block_hash: w.block_hash, on: self.height, ov, root, rooted: roots, ..Default::default() });
        }
        for (h, c) in &w.codes {
            if keccak256(c) != *h {
                return Err(Error::Invalid("code hash".into()));
            }
        }
        let mut sp = match parent {
            Some(p) if roots => Spec { height: w.height, block_hash: w.block_hash, on: self.height, ov: p.ov.clone(), acct: p.acct.clone(), tries: p.tries.clone(), root: [0; 32], rooted: true },
            Some(p) => Spec { height: w.height, block_hash: w.block_hash, on: self.height, ov: p.ov.clone(), ..Default::default() },
            None => Spec { height: w.height, block_hash: w.block_hash, on: self.height, rooted: roots, ..Default::default() },
        };
        let mut dirty_slots: HashMap<H256, Vec<H256>> = HashMap::new();
        let mut rewrite: BTreeSet<H256> = BTreeSet::new();
        let mut acct_dirty: Vec<H256> = Vec::with_capacity(w.accounts.len());
        for a in &w.accounts {
            let e = sp.ov.accts.entry(a.key).or_insert_with(OvAcct::default);
            acct_dirty.push(a.key);
            let wipe = matches!(a.change, AcctChange::Delete) || a.wipe_storage;
            match a.change {
                AcctChange::Set(x) => e.state = AcctState::Set(x),
                AcctChange::Delete => e.state = AcctState::Deleted,
                AcctChange::None => {}
            }
            if wipe {
                e.wiped = true;
                e.slots.clear();
                e.sroot = Some((EMPTY_ROOT, 0));
                sp.tries.remove(&a.key);
                dirty_slots.remove(&a.key);
                rewrite.insert(a.key);
            }
            if matches!(a.change, AcctChange::Delete) {
                continue;
            }
            if !a.slots.is_empty() {
                let d = dirty_slots.entry(a.key).or_default();
                for (k, v) in &a.slots {
                    e.slots.insert(*k, *v);
                    d.push(*k);
                }
            }
        }
        for (h, c) in &w.codes {
            sp.ov.codes.entry(*h).or_insert_with(|| Arc::from(&c[..]));
        }
        if !roots {
            return Ok(sp);
        }
        // storage roots: an account with a store cut trie (and no wipe in this layer chain)
        // updates a delta over it; the rest rehash whole
        let mut deep: Vec<(H256, Delta, Vec<H256>)> = Vec::new();
        let mut shallow: Vec<H256> = Vec::new();
        for (k, slots) in dirty_slots {
            if self.tries.contains_key(&k) && !sp.ov.accts[&k].wiped {
                deep.push((k, sp.tries.remove(&k).unwrap_or_default(), slots));
            } else {
                shallow.push(k);
            }
        }
        for k in rewrite {
            if !shallow.contains(&k) && matches!(sp.ov.accts[&k].state, AcctState::Set(_) | AcctState::Untouched) {
                shallow.push(k);
            }
        }
        let (deep_res, shallow_res) = {
            let v = View { base: self.backend.flat(), layers: [self.frozen.as_deref(), Some(&self.live), Some(&sp.ov)], tries: no_tries(), five_fields: self.cfg.five_fields };
            let deep_res: Vec<Result<crate::node::Pos>> = deep
                .par_iter_mut()
                .map(|(k, d, slots)| {
                    let src = v.storage_source(k);
                    let mut o = Over { t: &self.tries[k], d };
                    update_keys_in(&mut o, &src, &mut Hasher::default(), slots, w.height)?;
                    Ok(o.root_pos())
                })
                .collect();
            let shallow_res: Vec<Result<(H256, crate::node::Pos)>> = shallow
                .par_iter()
                .map_init(Hasher::default, |h, k| {
                    let kv = v.slots_range(k, &[0; 32], None)?;
                    let keys: Vec<H256> = kv.iter().map(|x| x.0).collect();
                    let mut vals = Vec::with_capacity(kv.len() * 34);
                    let mut ends = Vec::with_capacity(kv.len());
                    for (_, x) in &kv {
                        storage_leaf(&mut vals, x);
                        ends.push(vals.len());
                    }
                    let mut vs = Vec::with_capacity(ends.len());
                    let mut s = 0;
                    for e in ends {
                        vs.push(&vals[s..e]);
                        s = e;
                    }
                    Ok((*k, h.range(&keys, &vs, 0)))
                })
                .collect();
            (deep_res, shallow_res)
        };
        for ((k, d, _), p) in deep.into_iter().zip(deep_res) {
            let p = p?;
            sp.ov.accts.get_mut(&k).unwrap().sroot = Some((p.root_hash(), p.count));
            sp.tries.insert(k, d);
        }
        for r in shallow_res {
            let (k, p) = r?;
            sp.ov.accts.get_mut(&k).unwrap().sroot = Some((p.root_hash(), p.count));
        }
        // account trie
        let mut acct = std::mem::take(&mut sp.acct);
        let root = {
            let v = View { base: self.backend.flat(), layers: [self.frozen.as_deref(), Some(&self.live), Some(&sp.ov)], tries: no_tries(), five_fields: self.cfg.five_fields };
            let mut o = Over { t: &self.acct, d: &mut acct };
            update_keys_in(&mut o, &v, &mut Hasher::default(), &acct_dirty, w.height)?;
            o.root_pos().root_hash()
        };
        sp.acct = acct;
        sp.root = root;
        Ok(sp)
    }
}
