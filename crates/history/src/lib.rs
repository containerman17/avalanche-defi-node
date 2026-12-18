//! One independent database per Monday 00:00 UTC chain-time week.
//! Only the last week receives writes. A read pins the visible height ranges,
//! so the writer never holds the catalog lock across an I/O operation.
mod logs;
mod week;

use anyhow::{ensure, Context, Result};
use keccak_asm::Keccak256;
pub use logs::LogFilter;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};
use week::{Week, ACCOUNT, BLOCK_HASH, SLOT, TX_HASH, WIPED};

pub type Address = [u8; 20];
pub type Hash = [u8; 32];
pub type Validators = Vec<(Address, u64)>;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Account {
    pub nonce: u64,
    pub balance: Hash,
    pub code_hash: Hash,
    pub multicoin: bool,
}

/// Before-images in execution order. A wipe must supply every pre-wipe
/// nonzero slot, including those the block writes again after the wipe.
#[derive(Clone, Debug)]
pub enum Change {
    Account(Address, Option<Account>),
    Slot(Address, Hash, Hash),
    /// Firewood scans have only the hash of the normalized C-Chain slot.
    WipedSlot(Address, Hash, Hash),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Block {
    pub height: u64,
    pub hash: Hash,
    pub parent_hash: Hash,
    /// Executed state root, independent of delayed header settlement.
    pub root: Hash,
    pub id: Hash,
    pub parent_id: Hash,
    pub timestamp: u64,
    pub parent_time: u64,
    pub parent_proposer_time: u64,
    pub base_fee: u64,
    pub gas_consumed: u64,
    pub clock: [u64; 5],
    /// Proposer scheduling uses the parent wrapper's P height.
    pub p_height: u64,
    pub validators: Validators,
    pub wrapped: Vec<u8>,
    pub inner: Vec<u8>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub hash: Hash,
    pub status: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub logs: Vec<Log>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<Hash>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredReceipt {
    pub height: u64,
    pub index: u32,
    pub first_log: u32,
    pub receipt: Receipt,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WeekRange {
    pub path: PathBuf,
    pub first: u64,
    pub last: u64,
    pub first_timestamp: u64,
    pub last_timestamp: u64,
}

#[derive(Clone)]
pub struct History(Arc<Inner>);

struct Inner {
    dir: PathBuf,
    weeks: RwLock<Arc<Vec<Week>>>,
    writer: Mutex<()>,
    lock: File,
}

pub fn calendar_week(timestamp: u64) -> u64 {
    // The Unix epoch began on Thursday.
    (timestamp / 86_400 + 3) / 7
}

fn slot_hash(slot: &Hash) -> Hash {
    Keccak256::digest(slot).into()
}

impl History {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let lock = File::open(&dir)?;
        lock.try_lock().context("lock history directory")?;
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            File::open(parent)?.sync_all()?;
        }
        let mut paths = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().context("invalid history path")?;
            if name == ".opening" {
                // A staged week was never published or acknowledged.
                continue;
            }
            let first: u64 = name.strip_prefix("week-").context("unexpected history file")?.parse()?;
            ensure!(name == format!("week-{first:020}") && entry.file_type()?.is_dir(), "bad week path {name}");
            paths.push((first, entry.path()));
        }
        paths.sort_unstable();
        let mut weeks: Vec<Week> = Vec::new();
        for (first, path) in paths {
            let w = Week::open(path, first)?;
            if let Some(prev) = weeks.last() {
                let b = w.block(first)?;
                prev.validate_next(&b)?;
                ensure!(calendar_week(b.timestamp) > calendar_week(prev.range.last_timestamp), "split archive week");
            }
            weeks.push(w);
        }
        lock.sync_all()?;
        Ok(Self(Arc::new(Inner { dir, weeks: RwLock::new(Arc::new(weeks)), writer: Mutex::new(()), lock })))
    }

    fn weeks(&self) -> Arc<Vec<Week>> {
        self.0.weeks.read().unwrap().clone()
    }

    pub fn ranges(&self) -> Vec<WeekRange> {
        self.weeks().iter().map(|w| w.range.clone()).collect()
    }

    pub fn first(&self) -> Option<u64> {
        self.weeks().first().map(|w| w.range.first)
    }

    pub fn head(&self) -> Option<(u64, Hash)> {
        self.weeks().last().map(|w| (w.range.last, w.tip.hash))
    }

    /// Export one complete range while the writer is paused. Ingesting the sorted
    /// view preserves undo and indexes, including the final journal-only rows.
    pub fn compact_week(&self, first: u64, dir: &Path) -> Result<()> {
        let _guard = self.0.writer.lock().unwrap();
        let weeks = self.weeks();
        let week = find(&weeks, first).context("unknown week")?;
        ensure!(week.range.first == first, "not the beginning of a week");
        week.compact_copy(dir)
    }

    /// Call after bytecode sync, before Firewood commit. An error must stop
    /// the writer. A replay of an already archived block leaves its undo intact.
    pub fn append(&self, b: &Block, receipts: &[Receipt], changes: &[Change]) -> Result<()> {
        let _guard = self.0.writer.lock().unwrap();
        let weeks = self.weeks();
        if let Some(last) = weeks.last() {
            if b.height <= last.range.last {
                let old = find(&weeks, b.height).context("replay before retained history")?.meta(b.height)?;
                ensure!(old.id == b.id && old.hash == b.hash && old.root == b.root, "conflicting finalization at {}", b.height);
                return Ok(());
            }
            last.validate_next(b)?;
        }
        let mut next = (*weeks).clone();
        match next.last_mut() {
            Some(w) if calendar_week(w.range.last_timestamp) == calendar_week(b.timestamp) => {
                w.append(b, receipts, changes)?;
            }
            _ => {
                // A sealed week never gets another write to flush its last partial memtable.
                if let Some(previous) = next.last() {
                    previous.table.rotate_memtable()?;
                }
                let tmp = self.0.dir.join(".opening");
                if tmp.try_exists()? {
                    fs::remove_dir_all(&tmp)?;
                }
                Week::create(&tmp, b, receipts, changes)?;
                let path = self.0.dir.join(format!("week-{:020}", b.height));
                fs::rename(&tmp, &path)?;
                self.0.lock.sync_all()?;
                next.push(Week::open(path, b.height)?);
            }
        }
        *self.0.weeks.write().unwrap() = Arc::new(next);
        Ok(())
    }

    pub fn block(&self, height: u64) -> Result<Option<Block>> {
        find(&self.weeks(), height).map(|w| w.block(height)).transpose()
    }

    pub fn block_by_hash(&self, hash: Hash) -> Result<Option<Block>> {
        for w in self.weeks().iter().rev() {
            if let Some(h) = w.lookup(BLOCK_HASH, hash)? {
                if h <= w.range.last {
                    let b = w.block(h)?;
                    ensure!(b.hash == hash, "bad block hash index");
                    return Ok(Some(b));
                }
            }
        }
        Ok(None)
    }

    pub fn transaction(&self, hash: Hash) -> Result<Option<StoredReceipt>> {
        for w in self.weeks().iter().rev() {
            if let Some(n) = w.lookup(TX_HASH, hash)? {
                if n < w.tip.end_tx {
                    let r = w.receipt(n)?;
                    ensure!(r.receipt.hash == hash, "bad transaction hash index");
                    return Ok(Some(r));
                }
            }
        }
        Ok(None)
    }

    pub fn receipts(&self, height: u64) -> Result<Option<Vec<StoredReceipt>>> {
        let weeks = self.weeks();
        let Some(w) = find(&weeks, height) else { return Ok(None) };
        let m = w.meta(height)?;
        let mut rows = Vec::new();
        for n in m.first_tx..m.end_tx {
            let r = w.receipt(n)?;
            ensure!(r.height == height && r.index as u64 == n - m.first_tx, "bad receipt position");
            rows.push(r);
        }
        Ok(Some(rows))
    }

    /// A None outer result means use the caller's pinned Firewood value at
    /// through. Some(None) means the account did not exist at height.
    pub fn account_after(&self, address: Address, height: u64, through: u64) -> Result<Option<Option<Account>>> {
        let weeks = self.weeks();
        let prefix = [&[ACCOUNT][..], &address].concat();
        for w in covered(&weeks, height, through)? {
            if let Some((_, bytes)) = w.first_change(&prefix, height + 1, through)? {
                return Ok(Some(week::decode(&bytes)?));
            }
        }
        Ok(None)
    }

    /// Slot is the unhashed, normalized C-Chain key.
    pub fn slot_after(&self, address: Address, slot: Hash, height: u64, through: u64) -> Result<Option<Hash>> {
        let weeks = self.weeks();
        let plain = [&[SLOT][..], &address, &slot].concat();
        let wiped = [&[WIPED][..], &address, &slot_hash(&slot)].concat();
        for w in covered(&weeks, height, through)? {
            let regular = w.first_change(&plain, height + 1, through)?;
            let erased = w.first_change(&wiped, height + 1, through)?;
            if let Some((_, bytes)) = regular.into_iter().chain(erased).min_by_key(|x| x.0) {
                return Ok(Some(bytes.as_ref().try_into()?));
            }
        }
        Ok(None)
    }
}

fn find(weeks: &[Week], height: u64) -> Option<&Week> {
    weeks.get(weeks.partition_point(|w| w.range.last < height)).filter(|w| w.range.first <= height)
}

fn covered(weeks: &[Week], height: u64, through: u64) -> Result<&[Week]> {
    ensure!(height <= through, "future history request");
    if height == through {
        return Ok(&[]);
    }
    let start = weeks.partition_point(|w| w.range.last <= height);
    let end = weeks.partition_point(|w| w.range.first <= through);
    ensure!(
        start < end && weeks[start].range.first <= height + 1 && weeks[end - 1].range.last >= through,
        "incomplete state history after {height} through {through}"
    );
    Ok(&weeks[start..end])
}

#[cfg(test)]
mod tests;
