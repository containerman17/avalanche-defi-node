use super::*;
use fjall::{
    config::{CompressionPolicy, PartitioningPolicy},
    CompressionType, Database, Keyspace, KeyspaceCreateOptions, OwnedWriteBatch, PersistMode, Slice,
};
use serde::de::DeserializeOwned;
use std::collections::HashSet;

const TABLE: &str = "history-v1";
const HEAD: &[u8] = b"h";
const META: u8 = b'm';
const WRAPPED: u8 = b'b';
const VALIDATORS: u8 = b'v';
const RECEIPT: u8 = b'r';
pub(super) const BLOCK_HASH: u8 = b'B';
pub(super) const TX_HASH: u8 = b'T';
pub(super) const ACCOUNT: u8 = b'a';
pub(super) const SLOT: u8 = b's';
pub(super) const WIPED: u8 = b'w';
pub(super) const ADDRESS: u8 = b'e';
pub(super) const TOPIC: u8 = b't';

#[derive(Clone)]
pub(super) struct Week {
    pub range: WeekRange,
    pub tip: Meta,
    pub table: Keyspace,
    validators: Arc<Validators>,
    db: Database,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Meta {
    pub hash: Hash,
    parent_hash: Hash,
    pub root: Hash,
    pub id: Hash,
    parent_id: Hash,
    timestamp: u64,
    parent_time: u64,
    parent_proposer_time: u64,
    base_fee: u64,
    gas_consumed: u64,
    clock: [u64; 5],
    p_height: u64,
    validator_ref: u64,
    inner_start: u32,
    inner_len: u32,
    pub first_tx: u64,
    pub end_tx: u64,
}

fn open_store(path: &Path, create: bool) -> Result<(Database, Keyspace)> {
    if !create {
        ensure!(path.join("version").is_file(), "missing database in {}", path.display());
    }
    // Fjall reserves one worker for flushes only with a pool of at least two.
    // A single compactor can block on its own full rotation queue during backfill.
    let db = Database::builder(path)
        .cache_size(8 * 1024 * 1024)
        .worker_threads(2)
        .journal_compression(CompressionType::Lz4)
        .open()?;
    ensure!(create || db.keyspace_exists(TABLE), "missing or incompatible archive keyspace");
    let table = db.keyspace(TABLE, || {
        // Each open week can hold on to the previous memtable as well.
        KeyspaceCreateOptions::default()
            .max_memtable_size(8 * 1024 * 1024)
            // Full table filters and indexes can exceed the per-shard block cache.
            .filter_block_partitioning_policy(PartitioningPolicy::all(true))
            .index_block_partitioning_policy(PartitioningPolicy::all(true))
            .data_block_compression_policy(CompressionPolicy::all(CompressionType::Lz4))
            .index_block_compression_policy(CompressionPolicy::all(CompressionType::Lz4))
    })?;
    Ok((db, table))
}

fn key(prefix: u8, n: u64) -> [u8; 9] {
    let mut bytes = [prefix; 9];
    bytes[1..].copy_from_slice(&n.to_be_bytes());
    bytes
}

fn by_hash(prefix: u8, hash: &Hash) -> Vec<u8> {
    [&[prefix][..], hash].concat()
}

pub(super) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    ensure!(rest.is_empty(), "archive row has trailing bytes");
    Ok(value)
}

fn get<T: DeserializeOwned>(table: &Keyspace, prefix: u8, n: u64) -> Result<T> {
    let bytes = table.get(key(prefix, n))?.with_context(|| format!("missing history row {prefix}/{n}"))?;
    decode(&bytes)
}

fn sorted_validators(b: &Block) -> Result<Arc<Validators>> {
    let mut v = b.validators.clone();
    v.sort_unstable();
    ensure!(!v.is_empty() && v.iter().all(|(_, weight)| *weight != 0), "invalid validator weights");
    ensure!(v.windows(2).all(|w| w[0].0 != w[1].0), "duplicate validator");
    Ok(Arc::new(v))
}

impl Week {
    pub fn compact_copy(&self, path: &Path) -> Result<()> {
        fs::create_dir(path)?;
        {
            let (_db, table) = open_store(path, true)?;
            let mut target = table.start_ingestion()?;
            for item in self.table.iter() {
                let (key, value) = item.into_inner()?;
                target.write(key, value)?;
            }
            target.finish()?;
        }
        let out = Self::open(path.to_path_buf(), self.range.first)?;
        ensure!(
            out.range.last == self.range.last && out.tip.id == self.tip.id,
            "compacted week head mismatch"
        );
        let mut copy = out.table.iter();
        for original in self.table.iter() {
            let row = copy.next().context("missing row in compacted week")?;
            ensure!(row.into_inner()? == original.into_inner()?, "compacted week row mismatch");
        }
        ensure!(copy.next().is_none(), "extra row in compacted week");
        Ok(())
    }

    pub fn create(path: &Path, b: &Block, receipts: &[Receipt], changes: &[Change]) -> Result<()> {
        let (db, table) = open_store(path, true)?;
        let validators = sorted_validators(b)?;
        commit(&db, &table, None, b, &validators, receipts, changes)?;
        drop(table);
        drop(db);
        File::open(path)?.sync_all()?;
        Ok(())
    }

    pub fn open(path: PathBuf, first: u64) -> Result<Self> {
        let (db, table) = open_store(&path, false)?;
        let head = table.get(HEAD)?.context("missing archive head")?;
        let (start, last): (u64, u64) = decode(&head)?;
        ensure!(start == first && last >= first, "bad week boundaries in {}", path.display());
        let begin: Meta = get(&table, META, first)?;
        let tip: Meta = get(&table, META, last)?;
        ensure!(
            begin.first_tx == 0
                && begin.validator_ref == first
                && begin.timestamp <= tip.timestamp
                && calendar_week(begin.timestamp) == calendar_week(tip.timestamp),
            "inconsistent week boundaries"
        );
        let range = WeekRange { path, first, last, first_timestamp: begin.timestamp, last_timestamp: tip.timestamp };
        let validators = Arc::new(get(&table, VALIDATORS, tip.validator_ref)?);
        let week = Self { range, tip, table, db, validators };
        week.block(first)?;
        if first != last {
            week.block(last)?;
        }
        Ok(week)
    }

    pub fn validate_next(&self, b: &Block) -> Result<()> {
        ensure!(self.range.last.checked_add(1) == Some(b.height), "archive gap before {}", b.height);
        ensure!(b.parent_hash == self.tip.hash && b.parent_id == self.tip.id, "archive parent mismatch at {}", b.height);
        ensure!(b.parent_time == self.tip.timestamp && b.timestamp >= b.parent_time, "archive time mismatch at {}", b.height);
        ensure!(b.p_height >= self.tip.p_height, "decreasing P height at {}", b.height);
        Ok(())
    }

    pub fn append(&mut self, b: &Block, receipts: &[Receipt], changes: &[Change]) -> Result<()> {
        let validators = if self.validators.as_slice() == b.validators { self.validators.clone() } else { sorted_validators(b)? };
        if b.p_height == self.tip.p_height {
            ensure!(validators == self.validators, "different weights for same P height");
        }
        self.tip = commit(&self.db, &self.table, Some(self), b, &validators, receipts, changes)?;
        self.range.last = b.height;
        self.range.last_timestamp = b.timestamp;
        self.validators = validators;
        Ok(())
    }

    pub fn meta(&self, height: u64) -> Result<Meta> {
        let m: Meta = get(&self.table, META, height)?;
        ensure!(
            self.range.first <= height && height <= self.range.last && m.first_tx <= m.end_tx && m.end_tx <= self.tip.end_tx,
            "invalid block range"
        );
        Ok(m)
    }

    pub fn block(&self, height: u64) -> Result<Block> {
        let m = self.meta(height)?;
        let wrapped = self.table.get(key(WRAPPED, height))?.context("missing block wrapper")?.to_vec();
        let start = m.inner_start as usize;
        let end = start.checked_add(m.inner_len as usize).context("inner length overflow")?;
        let inner = wrapped.get(start..end).context("invalid inner block")?.to_vec();
        let validators = get(&self.table, VALIDATORS, m.validator_ref)?;
        Ok(Block {
            height,
            hash: m.hash,
            parent_hash: m.parent_hash,
            root: m.root,
            id: m.id,
            parent_id: m.parent_id,
            timestamp: m.timestamp,
            parent_time: m.parent_time,
            parent_proposer_time: m.parent_proposer_time,
            base_fee: m.base_fee,
            gas_consumed: m.gas_consumed,
            clock: m.clock,
            p_height: m.p_height,
            validators,
            wrapped,
            inner,
        })
    }

    pub fn lookup(&self, tag: u8, hash: Hash) -> Result<Option<u64>> {
        self.table.get(by_hash(tag, &hash))?.map(|b| Ok(u64::from_be_bytes(b.as_ref().try_into()?))).transpose()
    }

    pub fn receipt(&self, n: u64) -> Result<StoredReceipt> {
        get(&self.table, RECEIPT, n)
    }

    pub fn first_change(&self, prefix: &[u8], from: u64, to: u64) -> Result<Option<(u64, Slice)>> {
        let lo = [prefix, &from.to_be_bytes()].concat();
        let hi = [prefix, &to.to_be_bytes()].concat();
        let Some(row) = self.table.range(lo..=hi).next() else { return Ok(None) };
        let (k, v) = row.into_inner()?;
        Ok(Some((u64::from_be_bytes(k[prefix.len()..].try_into()?), v)))
    }
}

fn commit(
    db: &Database,
    table: &Keyspace,
    previous: Option<&Week>,
    b: &Block,
    validators: &Validators,
    receipts: &[Receipt],
    changes: &[Change],
) -> Result<Meta> {
    let height = b.height;
    ensure!(height > 0 && !b.inner.is_empty() && b.wrapped.len() > b.inner.len(), "expected a wrapped C block");
    let start = memchr::memmem::find(&b.wrapped, &b.inner).context("inner block missing from wrapper")?;
    let first_tx = previous.map_or(0, |w| w.tip.end_tx);
    let end_tx = first_tx.checked_add(receipts.len() as u64).context("transaction number overflow")?;
    let mut batch = db.batch().durability(Some(PersistMode::SyncAll));
    let validator_ref = match previous {
        Some(w) if w.validators.as_ref() == validators => w.tip.validator_ref,
        _ => {
            batch.insert(table, key(VALIDATORS, height), postcard::to_allocvec(validators)?);
            height
        }
    };
    let m = Meta {
        hash: b.hash,
        parent_hash: b.parent_hash,
        root: b.root,
        id: b.id,
        parent_id: b.parent_id,
        timestamp: b.timestamp,
        parent_time: b.parent_time,
        parent_proposer_time: b.parent_proposer_time,
        base_fee: b.base_fee,
        gas_consumed: b.gas_consumed,
        clock: b.clock,
        p_height: b.p_height,
        validator_ref,
        inner_start: start.try_into()?,
        inner_len: b.inner.len().try_into()?,
        first_tx,
        end_tx,
    };
    batch.insert(table, key(META, height), postcard::to_allocvec(&m)?);
    batch.insert(table, key(WRAPPED, height), b.wrapped.as_slice());
    batch.insert(table, by_hash(BLOCK_HASH, &b.hash), height.to_be_bytes());
    insert_changes(&mut batch, table, height, changes)?;
    insert_receipts(&mut batch, table, height, first_tx, receipts)?;
    let first = previous.map_or(height, |w| w.range.first);
    batch.insert(table, HEAD, postcard::to_allocvec(&(first, height))?);
    batch.commit()?;
    Ok(m)
}

fn insert_changes(batch: &mut OwnedWriteBatch, table: &Keyspace, height: u64, changes: &[Change]) -> Result<()> {
    let mut seen = HashSet::new();
    let h = height.to_be_bytes();
    for change in changes {
        match *change {
            Change::Account(address, ref old) => {
                if seen.insert((address, None)) {
                    batch.insert(table, [&[ACCOUNT][..], &address, &h].concat(), postcard::to_allocvec(old)?);
                }
            }
            Change::Slot(address, slot, old) | Change::WipedSlot(address, slot, old) => {
                // A slot rewritten after a wipe can have two before-images in the input.
                let (tag, digest) = match change {
                    Change::WipedSlot(..) => (WIPED, slot),
                    _ => (SLOT, slot_hash(&slot)),
                };
                if seen.insert((address, Some(digest))) {
                    batch.insert(table, [&[tag][..], &address, &slot, &h].concat(), old);
                }
            }
        }
    }
    Ok(())
}

fn insert_receipts(batch: &mut OwnedWriteBatch, table: &Keyspace, height: u64, first: u64, receipts: &[Receipt]) -> Result<()> {
    let mut cumulative = 0_u64;
    let mut first_log = 0_u32;
    let mut hashes = HashSet::new();
    for (i, r) in receipts.iter().enumerate() {
        ensure!(hashes.insert(r.hash), "duplicate transaction in {height}");
        cumulative = cumulative.checked_add(r.gas_used).context("gas overflow")?;
        ensure!(cumulative == r.cumulative_gas_used, "bad receipt cumulative gas at {height}/{i}");
        let n = first + i as u64;
        let mut entries = HashSet::new();
        for log in &r.logs {
            ensure!(log.topics.len() <= 4, "too many topics");
            entries.insert([&[ADDRESS][..], &log.address, &n.to_be_bytes()].concat());
            for (j, topic) in log.topics.iter().enumerate() {
                entries.insert([&[TOPIC, j as u8][..], topic, &n.to_be_bytes()].concat());
            }
        }
        for k in entries {
            batch.insert(table, k, &[][..]);
        }
        let row = StoredReceipt { height, index: i.try_into()?, first_log, receipt: r.clone() };
        first_log = first_log.checked_add(r.logs.len().try_into()?).context("log index overflow")?;
        batch.insert(table, key(RECEIPT, n), postcard::to_allocvec(&row)?);
        batch.insert(table, by_hash(TX_HASH, &r.hash), n.to_be_bytes());
    }
    Ok(())
}
