//! Immutable seed plus verified additions, both [hash, u32 BE length, bytes].
//! Only offsets stay in RAM. A view's byte limit excludes later deployments.
use crate::{corrupt, keccak::keccak256, Error, Result, EMPTY_CODE, H256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::{Arc, RwLock};

const MAX_CODE: usize = 1 << 24;

#[derive(Clone, Copy)]
struct Entry {
    seed: bool,
    pos: u64,
    len: u32,
}

impl Entry {
    fn visible(self, end: u64) -> bool {
        self.seed || self.pos + u64::from(self.len) <= end
    }
}

pub(super) struct Codes {
    seed: File,
    delta: File,
    index: RwLock<HashMap<H256, Entry>>,
}

pub(super) fn check(hash: &H256, code: &[u8]) -> Result<()> {
    if code.len() > MAX_CODE || keccak256(code) != *hash {
        return Err(Error::Invalid("bytecode length or hash".into()));
    }
    Ok(())
}

pub(super) fn write(out: &mut impl Write, hash: &H256, code: &[u8]) -> Result<()> {
    out.write_all(hash)?;
    out.write_all(&(code.len() as u32).to_be_bytes())?;
    out.write_all(code)?;
    Ok(())
}

impl Codes {
    pub(super) fn open(dir: &Path, bytes: u64, end: u64) -> Result<Self> {
        let seed = File::open(dir.join("code.bin"))?;
        if seed.metadata()?.len() != bytes {
            return corrupt("Firewood seed code.bin size");
        }
        let path = dir.join("code.delta");
        if path.is_symlink() {
            return corrupt("code.delta must be private");
        }
        let delta = OpenOptions::new().create(end == 0).append(true).read(true).open(path)?;
        if std::os::unix::fs::MetadataExt::nlink(&delta.metadata()?) != 1 {
            return corrupt("code.delta must be private");
        }
        let len = delta.metadata()?.len();
        if len < end {
            return corrupt("code.delta shorter than Firewood checkpoint");
        }
        let mut codes = Self {
            seed,
            delta,
            index: RwLock::default(),
        };
        codes.scan(true, bytes)?;
        codes.scan(false, end)?;
        if len > end {
            codes.delta.set_len(end)?;
            codes.delta.sync_data()?;
        }
        Ok(codes)
    }

    fn scan(&mut self, seed: bool, end: u64) -> Result<()> {
        let f = if seed { &self.seed } else { &self.delta };
        let mut r = BufReader::with_capacity(1 << 20, f);
        let mut pos = 0;
        let mut code = Vec::new();
        let index = self.index.get_mut().unwrap();
        while end - pos >= 36 {
            let mut hash = [0; 32];
            let mut n = [0; 4];
            r.read_exact(&mut hash)?;
            r.read_exact(&mut n)?;
            let len = u32::from_be_bytes(n);
            if len as usize > MAX_CODE || end - pos < 36 + u64::from(len) {
                return corrupt(format!("invalid bytecode length at {pos}"));
            }
            code.resize(len as usize, 0);
            r.read_exact(&mut code)?;
            if keccak256(&code) != hash {
                return corrupt(format!("bytecode hash at {pos}"));
            }
            if index
                .insert(
                    hash,
                    Entry {
                        seed,
                        pos: pos + 36,
                        len,
                    },
                )
                .is_some()
            {
                return corrupt(format!("duplicate bytecode at {pos}"));
            }
            pos += 36 + u64::from(len);
        }
        if pos != end {
            return corrupt(format!("truncated bytecode at {pos}"));
        }
        Ok(())
    }

    pub(super) fn contains(&self, hash: &H256) -> bool {
        *hash == EMPTY_CODE || self.index.read().unwrap().contains_key(hash)
    }

    pub(super) fn hashes(&self, end: u64) -> Vec<H256> {
        self.index
            .read()
            .unwrap()
            .iter()
            .filter(|(_, e)| e.visible(end))
            .map(|(h, _)| *h)
            .collect()
    }

    pub(super) fn get(&self, hash: &H256, end: u64) -> Result<Option<Arc<[u8]>>> {
        if *hash == EMPTY_CODE {
            return Ok(Some(Arc::from([])));
        }
        let entry = self.index.read().unwrap().get(hash).copied();
        let Some(e) = entry.filter(|e| e.visible(end)) else {
            return Ok(None);
        };
        let f = if e.seed { &self.seed } else { &self.delta };
        let mut code = vec![0; e.len as usize];
        f.read_exact_at(&mut code, e.pos)?;
        check(hash, &code)?;
        Ok(Some(code.into()))
    }

    pub(super) fn append(&self, codes: &HashMap<H256, Arc<[u8]>>, mut pos: u64) -> Result<u64> {
        if codes.is_empty() {
            return Ok(pos);
        }
        let mut entries = Vec::with_capacity(codes.len());
        for (&hash, code) in codes {
            write(&mut &self.delta, &hash, code)?;
            entries.push((
                hash,
                Entry {
                    seed: false,
                    pos: pos + 36,
                    len: code.len() as u32,
                },
            ));
            pos += 36 + code.len() as u64;
        }
        self.delta.sync_data()?;
        self.index.write().unwrap().extend(entries);
        Ok(pos)
    }
}
