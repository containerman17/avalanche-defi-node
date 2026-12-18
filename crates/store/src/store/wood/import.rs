//! Offline, dense writes only. A valid checkpoint is published after a successful reopen.
use super::*;
use crate::base::{Base, SlotCursor};
use std::collections::HashSet;
use std::io::{BufWriter, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

type Op = BatchOp<Box<[u8]>, Box<[u8]>>;
const BATCH: usize = 196_608;

// Feed several top-level branches in each batch so Firewood can hash them in parallel.
struct Branch<'a> {
    owners: std::ops::Range<u64>,
    slots: SlotCursor<'a>,
    owner: Option<H256>,
}

impl Branch<'_> {
    fn fill(&mut self, base: &Base, codes: &HashSet<H256>, ops: &mut Vec<Op>, limit: usize) -> Result<()> {
        while ops.len() < limit {
            if let Some(owner) = self.owner {
                if let Some(&(a, k, v)) = self.slots.peek()?.filter(|entry| entry.0 == owner) {
                    if v == [0; 32] {
                        return corrupt("zero slot in flat base");
                    }
                    let mut value = Vec::with_capacity(33);
                    storage_leaf(&mut value, &v);
                    ops.push(BatchOp::Put {
                        key: Box::new(slot_key(&a, &k)),
                        value: value.into_boxed_slice(),
                    });
                    self.slots.advance();
                    continue;
                }
            }
            let Some(i) = self.owners.next() else { break };
            let r = base.acct_at(i)?;
            if r.acct.code_hash != EMPTY_CODE && !codes.contains(&r.acct.code_hash) {
                return corrupt(format!("missing code for {}", hex(&r.hash)));
            }
            if (r.storage_root != EMPTY_ROOT) != self.slots.peek()?.is_some_and(|entry| entry.0 == r.hash) {
                return corrupt(format!("inconsistent storage for {}", hex(&r.hash)));
            }
            let mut value = Vec::with_capacity(112);
            account_leaf(&mut value, &r.acct, &r.storage_root, true);
            ops.push(BatchOp::Put {
                key: Box::new(r.hash),
                value: value.into_boxed_slice(),
            });
            self.owner = Some(r.hash);
        }
        Ok(())
    }
}

fn import(base: &Base, codes: &HashSet<H256>, db: &dyn DynDb) -> Result<()> {
    let mut branches = Vec::new();
    let mut end = base.h.n_accounts;
    for nibble in (0..16).rev() {
        let mut key = [0; 32];
        key[0] = nibble << 4;
        let start = base.acct_lower_bound(&key)?;
        branches.push(Branch {
            owners: start..end,
            slots: base.slot_cursor_at(&key, &[0; 32])?,
            owner: None,
        });
        end = start;
    }
    let total = base.h.n_accounts + base.h.n_slots;
    let mut done = 0;
    let mut batches = 0;
    while done < total {
        let mut batch = Vec::with_capacity(BATCH);
        while batch.len() < BATCH {
            let before = batch.len();
            for branch in &mut branches {
                let limit = (batch.len() + BATCH / 16).min(BATCH);
                branch.fill(base, codes, &mut batch, limit)?;
            }
            if batch.len() == before {
                break;
            }
        }
        if batch.is_empty() || done + batch.len() as u64 > total {
            return corrupt("flat base record count");
        }
        done += batch.len() as u64;
        let p = db.propose(batch.into_boxed_slice())?;
        if done == total {
            check_root("converted base", base.h.state_root, root(p.root_hash())?)?;
        }
        p.commit()?;
        batches += 1;
        if batches % 100 == 0 || done == total {
            println!("Imported {done}/{total} trie records");
        }
    }
    check_root("converted base", base.h.state_root, root(db.root_hash())?)
}

fn check_root(what: &str, want: H256, got: H256) -> Result<()> {
    if want != got {
        return Err(Error::RootMismatch {
            what: what.into(),
            want,
            got,
        });
    }
    Ok(())
}

impl Store {
    /// Offline conversion. `after` spans the gap to an exactly settled height.
    /// The input base must be immutable throughout. The destination must be new.
    pub fn convert_firewood(base: &Base, after: &[(H256, BlockWrites)], dir: &Path) -> Result<()> {
        let h = &base.h;
        if !h.five_fields || !matches!(h.network_id, 1 | 5) || h.height == 0 || h.block_hash == [0; 32] {
            return Err(Error::Invalid("need a C-Chain base with five-field accounts".into()));
        }
        let mut tip = Block {
            height: h.height,
            hash: h.block_hash,
            root: h.state_root,
            delta_len: 0,
        };
        for (root, w) in after {
            if w.height != tip.height + 1 || w.block_hash == [0; 32] {
                return corrupt("non-contiguous checkpoint writes");
            }
            tip = Block {
                height: w.height,
                hash: w.block_hash,
                root: *root,
                delta_len: 0,
            };
        }
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        let lock = File::open(dir)?;
        lock.lock()?;
        let mut out = BufWriter::with_capacity(1 << 20, File::create_new(dir.join("code.bin"))?);
        let mut hashes = HashSet::with_capacity(h.n_codes as usize);
        for i in 0..h.n_codes {
            let (hash, bytes) = base.code_at(i)?;
            code::check(&hash, bytes)?;
            if !hashes.insert(hash) {
                return corrupt("duplicate code in base");
            }
            code::write(&mut out, &hash, bytes)?;
        }
        for (_, w) in after {
            for (hash, bytes) in &w.codes {
                code::check(hash, bytes)?;
                if hashes.insert(*hash) {
                    code::write(&mut out, hash, bytes)?;
                }
            }
        }
        out.flush()?;
        out.get_ref().sync_all()?;
        let code_bytes = out.get_ref().metadata()?.len();
        drop(out);
        println!("Verified {} bytecodes for height {}", hashes.len(), tip.height);
        let path = dir.join("firewood");
        // A bulk revision contains a full batch of records. Keep only a few during import.
        let config = |create| {
            DbConfig::builder()
                .create_if_missing(create)
                .manager(RevisionManagerConfig::builder().max_revisions(3).build())
                .build()
        };
        let db = firewood::open(&path, Ethereum, config(true))?;
        import(base, &hashes, &*db)?;
        drop(hashes);
        for (want, w) in after {
            let mut ov = Overlay::default();
            Wood::stage(&mut ov, w)?;
            let view = db.revision(root(db.root_hash())?.into())?;
            let proposal = db.propose(Wood::batch(&view, &ov)?)?;
            check_root("converted tail", *want, root(proposal.root_hash())?)?;
            proposal.commit()?;
        }
        db.close()?;
        File::open(path.join("firewood.db"))?.sync_all()?;
        wal::sync_dir(&path)?;
        let db = firewood::open(&path, Ethereum, config(false))?;
        let disk = root(db.root_hash())?;
        db.close()?;
        check_root("reopened checkpoint", tip.root, disk)?;
        let json = serde_json::json!({
            "height": tip.height, "hash": format!("0x{}", hex(&tip.hash)), "root": format!("0x{}", hex(&disk)),
            "network_id": h.network_id, "code_bytes": code_bytes
        });
        let tmp = dir.join("checkpoint.tmp");
        fs::write(&tmp, json.to_string())?;
        File::open(&tmp)?.sync_all()?;
        fs::rename(tmp, dir.join("checkpoint.json"))?;
        wal::sync_dir(dir)?;
        println!("Firewood checkpoint {} root {}", tip.height, hex(&disk));
        Ok(())
    }
}
