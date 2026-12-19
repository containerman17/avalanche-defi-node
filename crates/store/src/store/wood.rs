//! Firewood current state and finalized revision publication.

mod checkpoint;
mod code;

use super::{Config, Store};
mod view;
use crate::overlay::{AcctState, OvAcct, Overlay};
use crate::types::*;
use crate::{AcctChange, BlockWrites};
use alloy_rlp::{Decodable, Header};
pub(super) use checkpoint::Seed;
use checkpoint::{Block, Head};
use code::Codes;
use firewood::api::{ArcDynDbView, DynDb, OwnedBatch};
use firewood::db::{BatchOp, DbConfig};
use firewood::manager::{CacheReadStrategy, RevisionManagerConfig};
use firewood_storage::NodeHashAlgorithm::Ethereum;
pub use view::{Finalized, View};

use std::fs::{self, File};
use std::num::{NonZeroU64, NonZeroUsize};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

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
    Ok((
        Account {
            nonce,
            balance,
            code_hash,
            multicoin,
        },
        root,
    ))
}

fn slot_key(a: &H256, s: &H256) -> [u8; 64] {
    let mut key = [0; 64];
    key[..32].copy_from_slice(a);
    key[32..].copy_from_slice(s);
    key
}

fn root(hash: Option<firewood::TrieHash>) -> Result<H256> {
    hash.map(Into::into)
        .ok_or_else(|| Error::Corrupt("missing Ethereum trie root".into()))
}

// The writer wakes halfway through the gap. Archive catch-up favors larger batches.
const ARCHIVE_GAP: u64 = 4096;
const PRUNED_GAP: u64 = 512;
// Lightweight settlement hashes do not pin any trie revisions.
const ROOTS: usize = ARCHIVE_GAP as usize + 1;

pub(crate) struct Wood {
    view: ArcDynDbView,
    db: Box<dyn DynDb>,
    codes: Arc<Codes>,
    finalized: Finalized,
    heads: File,
    head: Head,
    seed: Block,
    failed: bool,
    _lock: Arc<File>,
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
        self.codes.get(h, self.head.block.delta_len)
    }

    fn stage(ov: &mut Overlay, w: &BlockWrites) -> Result<()> {
        for (hash, bytes) in &w.codes {
            code::check(hash, bytes)?;
            ov.codes.entry(*hash).or_insert_with(|| Arc::from(&bytes[..]));
        }
        for a in &w.accounts {
            let e = ov.accts.entry(a.key).or_default();
            let wipe = a.wipe_storage || a.change == AcctChange::Delete;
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
                e.slots.insert(*k, *v);
            }
        }
        Ok(())
    }

    fn batch(view: &ArcDynDbView, ov: &Overlay) -> Result<OwnedBatch> {
        let mut batch = Vec::with_capacity(ov.accts.len());
        for (k, e) in &ov.accts {
            if e.wiped {
                batch.push(BatchOp::DeleteRange {
                    prefix: Box::<[u8]>::from(k.as_slice()),
                });
            }
            let acct = match e.state {
                AcctState::Deleted => continue,
                AcctState::Set(a) => Some(a),
                AcctState::Untouched => {
                    let old = view.val(k)?.as_deref().map(decode_account).transpose()?.map(|x| x.0);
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
                batch.push(BatchOp::Put {
                    key: k.as_slice().into(),
                    value: bytes.into_boxed_slice(),
                });
            }
            for (slot, value) in &e.slots {
                let key: Box<[u8]> = Box::new(slot_key(k, slot));
                if *value == [0; 32] {
                    batch.push(BatchOp::Delete { key });
                } else {
                    let mut bytes = Vec::with_capacity(33);
                    storage_leaf(&mut bytes, value);
                    batch.push(BatchOp::Put {
                        key,
                        value: bytes.into_boxed_slice(),
                    });
                }
            }
        }
        Ok(batch.into_boxed_slice())
    }

    pub(crate) fn speculate(&self, ov: &mut Overlay, w: &BlockWrites) -> Result<H256> {
        Self::stage(ov, w)?;
        // A proposal borrows its DB. Only the cumulative writes and hashes escape the read lock.
        let proposal = self.db.propose(Self::batch(&self.view, ov)?)?;
        for a in &w.accounts {
            if a.wipe_storage || !a.slots.is_empty() {
                let r = proposal
                    .val(&a.key)?
                    .as_deref()
                    .map(decode_account)
                    .transpose()?
                    .map_or(EMPTY_ROOT, |(_, r)| r);
                ov.accts.get_mut(&a.key).unwrap().sroot = Some((r, 0));
            }
        }
        root(proposal.root_hash())
    }

    fn apply(
        &mut self,
        w: &BlockWrites,
        expected: Option<H256>,
        clock: Option<[u64; 5]>,
        on_visible: impl FnOnce(&View) -> Result<()>,
    ) -> Result<H256> {
        if self.failed {
            return corrupt("Firewood writer stopped after a persistence error");
        }
        if w.height != self.head.block.height + 1 || w.block_hash == [0; 32] {
            return Err(Error::Invalid(format!(
                "invalid block {} after {}",
                w.height, self.head.block.height
            )));
        }
        let mut ov = Overlay::default();
        Self::stage(&mut ov, w)?;
        for a in ov.accts.values() {
            if let AcctState::Set(a) = a.state {
                if !ov.codes.contains_key(&a.code_hash) && !self.codes.contains(&a.code_hash) {
                    return corrupt(format!("missing code for account in block {}", w.height));
                }
            }
        }
        let proposal = self.db.propose(Self::batch(&self.view, &ov)?)?;
        let got = root(proposal.root_hash())?;
        if let Some(want) = expected {
            if got != want {
                return Err(Error::RootMismatch {
                    what: format!("Firewood proposal at {}", w.height),
                    want,
                    got,
                });
            }
        }
        ov.codes.retain(|h, _| !self.codes.contains(h));
        let mut view = View {
            block: Block {
                height: w.height,
                hash: w.block_hash,
                root: got,
                delta_len: self.head.block.delta_len,
            },
            trie: proposal.view(),
            pending: Arc::new(ov.codes),
            codes: self.codes.clone(),
            _lock: self._lock.clone(),
        };
        // Once the reader has seen this block, any error is fatal. Do not
        // publish a replacement or let Firewood outrun the archive or code.
        self.failed = true;
        self.finalized.publish(view.clone());
        on_visible(&view)?;
        view.block.delta_len = self.codes.append(&view.pending, view.block.delta_len)?;
        let head = Head {
            block: view.block,
            clock,
        };
        head.write(&mut self.heads)?;
        self.heads.sync_data()?;
        proposal.commit()?;
        if self.head.block.root != got {
            self.view = self.db.revision(got.into())?;
        }
        self.head = head;
        view.trie = self.view.clone();
        view.pending = Arc::default();
        self.finalized.committed(view);
        self.failed = false;
        Ok(got)
    }

    pub(super) fn close(self, file: &File) -> Result<Arc<File>> {
        drop(self.view);
        drop(self.finalized);
        self.db.close()?;
        file.sync_all()?;
        if self.failed {
            return corrupt("closed after Firewood publication failed");
        }
        Ok(self._lock)
    }
}

impl Store {
    pub(super) fn open_firewood(cfg: Config) -> Result<Self> {
        let dir = &cfg.dir;
        let seed = Seed::read(dir)?;
        if cfg.network_id != seed.network_id {
            return Err(Error::Invalid("incompatible Firewood seed network".into()));
        }
        let files = &cfg.firewood_dir;
        let meta = fs::symlink_metadata(files.join("firewood.db"))?;
        if !meta.is_file() || meta.nlink() != 1 || meta.permissions().readonly() || files.is_symlink() || dir.is_symlink() {
            return Err(Error::Invalid("Firewood requires a writable private copy".into()));
        }
        let lock = Arc::new(File::open(dir)?);
        lock.try_lock()
            .map_err(|e| Error::Invalid(format!("lock Firewood directory: {e}")))?;
        // Mixing old sidecars with a new checkpoint can silently discard a recovery suffix.
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.ends_with("firewood.anchor") || path.extension().is_some_and(|e| e == "wal") {
                return Err(Error::Invalid("restore a clean Firewood checkpoint".into()));
            }
        }
        let gap = if cfg.archive { ARCHIVE_GAP } else { PRUNED_GAP };
        let revisions = gap as usize + 1;
        let manager = RevisionManagerConfig::builder()
            .max_revisions(revisions)
            .max_persistence_gap(NonZeroU64::new(gap).unwrap())
            .node_cache_memory_limit(NonZeroUsize::new(512 << 20).unwrap())
            .cache_read_strategy(CacheReadStrategy::All)
            .build();
        let db = firewood::open(
            files,
            Ethereum,
            DbConfig::builder().create_if_missing(false).manager(manager).build(),
        )?;
        let disk = root(db.root_hash())?;
        let recent = checkpoint::recover(dir, seed.block, disk)?;
        let head = *recent.back().unwrap();
        let block = head.block;
        let codes = Arc::new(Codes::open(dir, seed.code_bytes, block.delta_len)?);
        let view = db.revision(disk.into())?;
        let finalized = Finalized::new(revisions, View {
            block,
            trie: view.clone(),
            codes: codes.clone(),
            pending: Arc::default(),
            _lock: lock.clone(),
        });
        let heads = checkpoint::replace(dir, &recent)?;
        let fw = Wood {
            db,
            head,
            heads,
            codes,
            view,
            finalized,
            seed: seed.block,
            failed: false,
            _lock: lock,
        };
        let base_height = recent.front().unwrap().block.height;
        let roots = recent.into_iter().map(|h| (h.block.height, h.block.root)).collect();
        Ok(Self {
            cfg,
            fw,
            height: block.height,
            block_hash: block.hash,
            base_height,
            roots,
        })
    }

    pub fn firewood_checkpoint(&self) -> bool {
        self.height == self.fw.seed.height
    }

    /// Time, fraction, excess, target exponent, minimum price exponent after H.
    pub fn clock(&self) -> Option<[u64; 5]> {
        self.fw.head.clock
    }

    pub fn finalized(&self) -> Finalized {
        self.fw.finalized.clone()
    }

    /// The callback can notify readers immediately. Its successful return
    /// certifies that any external archive is durable through this height.
    pub fn publish_final(
        &mut self,
        w: &BlockWrites,
        expected: Option<H256>,
        clock: [u64; 5],
        on_visible: impl FnOnce(&View) -> Result<()>,
    ) -> Result<H256> {
        let root = self.fw.apply(w, expected, Some(clock), on_visible)?;
        self.height = w.height;
        self.block_hash = w.block_hash;
        self.roots.push_back((w.height, root));
        if self.roots.len() > ROOTS {
            self.roots.pop_front();
        }
        Ok(root)
    }
}

#[cfg(test)]
mod tests;
