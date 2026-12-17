//! Firewood 9000 holds current state only. The normal node WAL owns history and recovery.

mod checkpoint;
mod code;
#[cfg(feature = "dense-snapshots")]
mod import;

use super::{Backend, Config, Store};
use crate::archive;
use crate::overlay::{AcctState, OvAcct, Overlay};
use crate::types::*;
use crate::wal::{self, Wal};
use crate::{AcctChange, BlockWrites};
use alloy_rlp::{Decodable, Header};
use checkpoint::Block;
pub(super) use checkpoint::Seed;
use code::Codes;
use firewood::api::{ArcDynDbView, DynDb, OwnedBatch};
use firewood::db::{BatchOp, DbConfig};
use firewood::manager::{CacheReadStrategy, RevisionManagerConfig};
use firewood_storage::NodeHashAlgorithm::Ethereum;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::num::{NonZeroU64, NonZeroUsize};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::Instant;

impl From<firewood::api::Error> for Error {
    fn from(e: firewood::api::Error) -> Self {
        Self::Corrupt(format!("Firewood: {e}"))
    }
}

impl From<alloy_rlp::Error> for Error {
    fn from(e: alloy_rlp::Error) -> Self {
        Self::Corrupt(format!("Firewood leaf: {e}"))
    }
}

fn word(buf: &mut &[u8]) -> Result<H256> {
    let bytes = Header::decode_bytes(buf, false)?;
    if bytes.len() > 32 || bytes.first() == Some(&0) {
        return corrupt("non-canonical Firewood word");
    }
    let mut value = [0; 32];
    value[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(value)
}

fn decode_slot(mut buf: &[u8]) -> Result<H256> {
    let v = word(&mut buf)?;
    if !buf.is_empty() || v == [0; 32] {
        return corrupt("invalid Firewood storage leaf");
    }
    Ok(v)
}

fn decode_account(mut buf: &[u8]) -> Result<(Account, H256)> {
    let mut fields = Header::decode_bytes(&mut buf, true)?;
    let nonce = u64::decode(&mut fields)?;
    let balance = word(&mut fields)?;
    let root = H256::decode(&mut fields)?;
    let code_hash = H256::decode(&mut fields)?;
    let multicoin = bool::decode(&mut fields)?;
    if !fields.is_empty() || !buf.is_empty() {
        return corrupt("trailing bytes in Firewood account");
    }
    Ok((Account { nonce, balance, code_hash, multicoin }, root))
}

fn slot_key(a: &H256, s: &H256) -> [u8; 64] {
    let mut key = [0; 64];
    key[..32].copy_from_slice(a);
    key[32..].copy_from_slice(s);
    key
}

fn root(hash: Option<firewood::TrieHash>) -> Result<H256> {
    hash.map(Into::into).ok_or_else(|| Error::Corrupt("missing Ethereum trie root".into()))
}

type BlockLog<'a> = (&'a mut Wal, &'a [u8], Option<&'a mut Vec<u8>>);

// AvalancheGo v1.15.5 uses the C-Chain commit interval as the maximum disk lag.
// Firewood wakes its writer halfway through the gap.
const DISK_GAP: NonZeroU64 = NonZeroU64::new(4096).unwrap();
const REVISIONS: usize = DISK_GAP.get() as usize + 1;

pub(crate) struct Wood {
    view: ArcDynDbView,
    db: Box<dyn DynDb>,
    codes: Codes,
    seed: Block,
    // Front is the oldest possible on-disk state. Equal-root commits consume no permits.
    revisions: VecDeque<u64>,
    sealed: VecDeque<Block>,
    _lock: File,
}

impl Wood {
    fn stored(&self, k: &H256) -> Result<Option<(Account, H256)>> {
        self.view.val(k)?.as_deref().map(decode_account).transpose()
    }

    pub(crate) fn account(&self, entry: Option<&OvAcct>, k: &H256) -> Result<Option<Account>> {
        match entry.map(|x| x.state) {
            Some(AcctState::Deleted) => Ok(None),
            Some(AcctState::Set(a)) => Ok(Some(a)),
            _ => Ok(self.stored(k)?.map(|(a, _)| a)),
        }
    }

    pub(crate) fn storage_root(&self, entry: Option<&OvAcct>, k: &H256) -> Result<H256> {
        if let Some((r, _)) = entry.and_then(|e| e.sroot) {
            return Ok(r);
        }
        Ok(self.stored(k)?.map_or(EMPTY_ROOT, |(_, r)| r))
    }

    pub(crate) fn slot(&self, entry: Option<&OvAcct>, a: &H256, s: &H256) -> Result<H256> {
        if let Some(e) = entry {
            if let Some(v) = e.slots.get(s) {
                return Ok(*v);
            }
            if e.wiped {
                return Ok([0; 32]);
            }
        }
        self.view.val(&slot_key(a, s))?.as_deref().map_or(Ok([0; 32]), decode_slot)
    }

    pub(crate) fn code(&self, ov: Option<&Overlay>, h: &H256) -> Result<Option<Arc<[u8]>>> {
        if let Some(c) = ov.and_then(|o| o.codes.get(h)) {
            return Ok(Some(c.clone()));
        }
        self.codes.get(h)
    }

    pub(super) fn code_hashes(&self) -> impl Iterator<Item = &H256> {
        self.codes.hashes()
    }

    pub(super) fn for_each_slot(&self, prefix: &[u8], mut visit: impl FnMut(&H256, &H256, &H256)) -> Result<()> {
        let mut first = [0; 32];
        first[..prefix.len()].copy_from_slice(prefix);
        for kv in self.view.iter_option(Some(&first))? {
            let (key, value) = kv.map_err(|e| Error::Corrupt(format!("Firewood storage scan: {e}")))?;
            if !key.starts_with(prefix) {
                break;
            }
            match key.len() {
                32 => continue, // account
                64 => visit(key[..32].try_into().unwrap(), key[32..].try_into().unwrap(), &decode_slot(&value)?),
                _ => return corrupt("Firewood storage key length"),
            }
        }
        Ok(())
    }

    // A wipe must also archive every nonzero slot it removes.
    fn wiped(&self, a: &H256, e: &OvAcct) -> Result<Vec<(H256, H256)>> {
        let mut slots = BTreeMap::new();
        if !e.wiped {
            self.for_each_slot(a, |_, k, v| {
                slots.insert(*k, *v);
            })?;
        }
        slots.extend(e.slots.iter().map(|(k, v)| (*k, *v)));
        Ok(slots.into_iter().filter(|(_, v)| *v != [0; 32]).collect())
    }

    // Staging in write order preserves the first old value even for repeated keys.
    fn stage(&self, ov: &mut Overlay, w: &BlockWrites, mut olds: Option<&mut Vec<u8>>) -> Result<()> {
        for (hash, bytes) in &w.codes {
            code::check(hash, bytes)?;
            ov.codes.entry(*hash).or_insert_with(|| Arc::from(&bytes[..]));
        }
        for a in &w.accounts {
            let e = ov.accts.entry(a.key).or_default();
            let wipe = a.wipe_storage || a.change == AcctChange::Delete;
            if let Some(out) = olds.as_deref_mut() {
                if a.change == AcctChange::None {
                    out.push(0);
                } else {
                    archive::put_account(out, self.account(Some(e), &a.key)?);
                }
                let gone = if wipe { self.wiped(&a.key, e)? } else { Vec::new() };
                archive::put_wiped(out, &gone);
            }
            if wipe {
                e.wiped = true;
                e.slots.clear();
                e.sroot = Some((EMPTY_ROOT, 0));
            }
            match a.change {
                AcctChange::Set(v) => e.state = AcctState::Set(v),
                AcctChange::Delete => {
                    e.state = AcctState::Deleted;
                    continue;
                }
                AcctChange::None => {}
            }
            for (k, v) in &a.slots {
                if let Some(out) = olds.as_deref_mut() {
                    out.extend(self.slot(Some(e), &a.key, k)?);
                }
                e.slots.insert(*k, *v);
            }
        }
        Ok(())
    }

    fn batch(&self, ov: &Overlay) -> Result<OwnedBatch> {
        let mut batch = Vec::with_capacity(ov.accts.len());
        for (k, e) in &ov.accts {
            if e.wiped {
                batch.push(BatchOp::DeleteRange { prefix: Box::<[u8]>::from(k.as_slice()) });
            }
            let acct = match e.state {
                AcctState::Deleted => continue,
                AcctState::Set(a) => Some(a),
                AcctState::Untouched => {
                    let old = self.account(None, k)?;
                    if old.is_none() && !e.slots.is_empty() {
                        return Err(Error::Invalid("storage write without an account".into()));
                    }
                    old.filter(|_| e.wiped)
                }
            };
            if let Some(a) = acct {
                let mut bytes = Vec::with_capacity(112);
                // Ethereum mode recomputes this RLP field from the storage subtree.
                account_leaf(&mut bytes, &a, &EMPTY_ROOT, true);
                batch.push(BatchOp::Put { key: k.as_slice().into(), value: bytes.into_boxed_slice() });
            }
            for (slot, value) in &e.slots {
                let key: Box<[u8]> = Box::new(slot_key(k, slot));
                if *value == [0; 32] {
                    batch.push(BatchOp::Delete { key });
                } else {
                    let mut bytes = Vec::with_capacity(33);
                    storage_leaf(&mut bytes, value);
                    batch.push(BatchOp::Put { key, value: bytes.into_boxed_slice() });
                }
            }
        }
        Ok(batch.into_boxed_slice())
    }

    pub(crate) fn speculate(&self, ov: &mut Overlay, w: &BlockWrites, rooted: bool) -> Result<H256> {
        self.stage(ov, w, None)?;
        if !rooted {
            return Ok([0; 32]);
        }
        // A proposal borrows its DB. Only the cumulative writes and hashes escape the read lock.
        let proposal = self.db.propose(self.batch(ov)?)?;
        for a in &w.accounts {
            if a.wipe_storage || !a.slots.is_empty() {
                let r = proposal.val(&a.key)?.as_deref().map(decode_account).transpose()?.map_or(EMPTY_ROOT, |(_, r)| r);
                ov.accts.get_mut(&a.key).unwrap().sroot = Some((r, 0));
            }
        }
        root(proposal.root_hash())
    }

    fn apply(&mut self, w: &BlockWrites, log: Option<BlockLog<'_>>, expected: Option<H256>) -> Result<H256> {
        let mut log = log;
        let mut ov = Overlay::default();
        self.stage(&mut ov, w, log.as_mut().and_then(|(_, _, olds)| olds.as_deref_mut()))?;
        let proposal = self.db.propose(self.batch(&ov)?)?;
        let got = root(proposal.root_hash())?;
        if let Some(want) = expected {
            if got != want {
                return Err(Error::RootMismatch { what: format!("Firewood proposal at {}", w.height), want, got });
            }
        }
        self.codes.insert(&w.codes)?;
        if let Some((wal, raw, olds)) = log {
            if let Some(olds) = olds {
                wal.append_v2(&got, w, olds, raw)?;
            } else {
                wal.append(&got, w)?;
            }
            // Firewood may publish the new root as soon as commit starts.
            wal.sync_wait(w.height)?;
        }
        let previous = root(self.view.root_hash())?;
        proposal.commit()?;
        if previous != got {
            if self.revisions.len() == REVISIONS {
                self.revisions.pop_front();
            }
            self.revisions.push_back(w.height);
            self.view = self.db.revision(got.into())?;
        }
        Ok(got)
    }

    pub(super) fn close(self) -> Result<()> {
        drop(self.view);
        self.db.close()?;
        Ok(())
    }
}

impl Store {
    pub(super) fn open_firewood(cfg: Config) -> Result<Self> {
        let dir = &cfg.dir;
        let seed = Seed::read(dir)?;
        if cfg.network_id != seed.network_id || !cfg.five_fields {
            return Err(Error::Invalid("Firewood checkpoint network or account format".into()));
        }
        let files = dir.join("firewood");
        let meta = fs::symlink_metadata(files.join("firewood.db"))?;
        if !meta.is_file() || meta.nlink() != 1 || meta.permissions().readonly() || files.is_symlink() || dir.is_symlink() {
            return Err(Error::Invalid("Firewood requires a writable private copy".into()));
        }
        let lock = File::open(dir)?;
        lock.try_lock().map_err(|e| Error::Invalid(format!("lock Firewood directory: {e}")))?;
        let anchor = Block::load(dir, seed.block.height)?;
        let segs = wal::segments(dir)?;
        if anchor.is_none() && !segs.is_empty() {
            return corrupt("Firewood WAL without a recovery anchor");
        }
        let base = anchor.unwrap_or(seed.block);
        if base.height < seed.block.height || (base.height == seed.block.height && base != seed.block) {
            return corrupt("Firewood anchor differs from checkpoint");
        }
        let manager = RevisionManagerConfig::builder()
            .max_revisions(REVISIONS)
            .max_persistence_gap(DISK_GAP)
            .node_cache_memory_limit(NonZeroUsize::new(512 << 20).unwrap())
            .cache_read_strategy(CacheReadStrategy::All)
            .build();
        let db = firewood::open(files, Ethereum, DbConfig::builder().create_if_missing(false).manager(manager).build())?;
        let disk = root(db.root_hash())?;
        if anchor.is_none() && disk != seed.block.root {
            return Err(Error::RootMismatch { what: "Firewood checkpoint".into(), want: seed.block.root, got: disk });
        }
        let codes = Codes::open(dir, seed.code_bytes, anchor.is_none())?;
        if anchor.is_none() && codes.len > 0 {
            return corrupt("Firewood code.delta without a recovery anchor");
        }
        if codes.len < base.delta_len {
            return corrupt("code.delta shorter than recovery anchor");
        }
        let mut delta_len = base.delta_len;
        if anchor.is_none() {
            base.save(dir)?;
        }
        let fw = Wood {
            view: db.revision(disk.into())?,
            db,
            codes,
            seed: seed.block,
            revisions: VecDeque::new(),
            sealed: VecDeque::new(),
            _lock: lock,
        };
        let empty = super::CutTrie { depth: 0, pos: vec![crate::node::Pos::EMPTY], memo: Default::default() };
        let mut s = Store::init(cfg, Backend::Firewood(Box::new(fw)), base.height, base.hash, base.root, empty, Default::default());
        let t = Instant::now();
        let mut matched = (base.root == disk).then_some(base.height);
        let mut last_good = None;
        let mut sealed = VecDeque::new();
        let mut read_s = 0.;
        for (i, (first, path)) in segs.iter().enumerate() {
            if *first <= base.height {
                continue;
            }
            if *first != s.height + 1 {
                return corrupt(format!("Firewood log section {first} after block {}", s.height));
            }
            let last = i + 1 == segs.len();
            let end = wal::scan_segment_timed(path, last, &mut read_s, |r, w| {
                if w.height != s.height + 1 {
                    return corrupt(format!("Firewood log block {} after {}", w.height, s.height));
                }
                s.wood().unwrap().codes.verify(&w.codes, &mut delta_len)?;
                if r == disk {
                    matched = Some(w.height);
                }
                s.height = w.height;
                s.block_hash = w.block_hash;
                s.push_root(w.height, r);
                Ok(())
            })?;
            if last {
                last_good = Some((path, *first, end));
            } else {
                sealed.push_back(Block { height: s.height, hash: s.block_hash, root: s.root(), delta_len });
            }
        }
        let matched = matched.ok_or_else(|| Error::Corrupt(format!("Firewood root {} absent from anchor and WAL", hex(&disk))))?;
        let Backend::Firewood(fw) = &mut s.backend else { unreachable!() };
        fw.codes.recover(delta_len)?;
        fw.revisions.push_back(matched);
        fw.sealed = sealed;
        // Only replay the suffix after the newest occurrence of the on-disk root.
        if matched < s.height {
            for (i, (first, path)) in segs.iter().enumerate() {
                if *first <= base.height || segs.get(i + 1).is_some_and(|(n, _)| *n <= matched + 1) {
                    continue;
                }
                wal::scan_segment(path, i + 1 == segs.len(), |r, w| {
                    if w.height > matched {
                        fw.apply(&w, None, Some(r))?;
                    }
                    Ok(())
                })?;
            }
        }
        s.replay.blocks = s.height - matched;
        s.stats.blocks = s.replay.blocks;
        s.replay.root_updates = s.replay.blocks;
        s.replay.total_s = t.elapsed().as_secs_f64();
        s.replay.read_s = read_s;
        s.wal = Some(match last_good {
            Some((path, first, good)) => Wal::reopen(path, first, good, s.height)?,
            None => Wal::create(&s.cfg.dir, s.height + 1)?,
        });
        s.count_sealed()?;
        if s.cfg.archive {
            s.cfg.archive = false;
            s.set_archive(true)?;
        }
        Ok(s)
    }

    /// A fresh checkpoint must be settled by an accepted descendant before execution.
    pub fn firewood_checkpoint(&self) -> bool {
        self.wood().is_some_and(|f| self.height == f.seed.height)
    }

    pub(super) fn apply_firewood(&mut self, w: &BlockWrites, raw: &[u8], expected: Option<H256>) -> Result<H256> {
        if w.height != self.height + 1 {
            return Err(Error::Invalid(format!("block {} after {}", w.height, self.height)));
        }
        let Backend::Firewood(fw) = &mut self.backend else { unreachable!() };
        let wal = self.wal.as_mut().unwrap();
        self.olds.clear();
        let root = fw.apply(w, Some((wal, raw, self.cfg.archive.then_some(&mut self.olds))), expected)?;
        let count = w.height + 1 - wal.first;
        self.height = w.height;
        self.block_hash = w.block_hash;
        self.push_root(w.height, root);
        self.stats.blocks += 1;
        self.head_time = self.next_time.take().filter(|x| x.0 == w.height).map(|x| x.1);
        let cut = self.cfg.section_every;
        if self.height.is_multiple_of(self.cfg.epoch) && (count >= self.cfg.section_max || (cut != 0 && count >= cut)) {
            self.cut()?;
        }
        self.checkpoint_firewood()?;
        Ok(root)
    }

    pub(super) fn seal_firewood(&mut self) {
        let root = self.root();
        if let Backend::Firewood(fw) = &mut self.backend {
            fw.sealed.push_back(Block { height: self.height, hash: self.block_hash, root, delta_len: fw.codes.len });
        }
    }

    pub(super) fn checkpoint_firewood(&mut self) -> Result<()> {
        let Backend::Firewood(fw) = &mut self.backend else { unreachable!() };
        let safe = self.settled.min(fw.revisions[0]);
        let Some(block) = fw.sealed.iter().rev().find(|b| b.height <= safe).copied() else { return Ok(()) };
        let dir = &self.cfg.dir;
        block.save(dir)?;
        self.base_height = block.height;
        self.sealed.retain(|(h, _)| *h > block.height);
        fw.sealed.retain(|b| b.height > block.height);
        if self.cfg.archive {
            // Moves can cross filesystems. Wait for the side indexes off the execution thread.
            let prior = std::mem::take(&mut self.index_jobs);
            let (dir, adir, failed) = (dir.clone(), self.cfg.archive_dir.clone(), self.archive_failed.clone());
            let (time, keep, clock) = (self.head_time, self.cfg.keep_s, self.cfg.time_of.clone());
            self.index_jobs.push(std::thread::spawn(move || {
                let indexed = Self::finish_index(prior);
                if let Some(ad) = &adir {
                    super::move_sections(&failed, &dir, ad, block.height);
                }
                super::trim_sections(&failed, &dir, adir.as_deref(), block.height, time, keep, &clock);
                indexed
            }));
        } else {
            for (first, path) in wal::segments(dir)? {
                if first <= block.height && wal::first_is_v1(&path)? {
                    fs::remove_file(path)?;
                }
            }
            wal::sync_dir(dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
