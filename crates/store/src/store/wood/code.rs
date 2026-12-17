//! The immutable seed and new contracts use the same hash | u32 BE length | bytes format.
//! Keep offsets instead of a second copy of all bytecode in RAM or on disk.

use crate::{corrupt, keccak::keccak256, Error, Result, EMPTY_CODE, H256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;

const MAX_CODE: usize = 1 << 24;

pub(super) struct Codes {
    seed: File,
    delta: File,
    index: HashMap<H256, (bool, u64, u32)>,
    pub(super) len: u64,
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
    pub(super) fn open(dir: &Path, bytes: u64, create: bool) -> Result<Self> {
        let seed = File::open(dir.join("code.bin"))?;
        if seed.metadata()?.len() != bytes {
            return corrupt("Firewood seed code.bin size");
        }
        let path = dir.join("code.delta");
        if path.is_symlink() {
            return corrupt("code.delta must be private");
        }
        let delta = OpenOptions::new().create(create).append(true).read(true).open(path)?;
        if std::os::unix::fs::MetadataExt::nlink(&delta.metadata()?) != 1 {
            return corrupt("code.delta must be private");
        }
        let mut codes = Self { seed, delta, index: HashMap::new(), len: 0 };
        codes.scan(true)?;
        codes.scan(false)?;
        codes.len = codes.delta.metadata()?.len();
        Ok(codes)
    }

    fn scan(&mut self, seed: bool) -> Result<()> {
        let f = if seed { &self.seed } else { &self.delta };
        let end = f.metadata()?.len();
        let mut r = BufReader::with_capacity(1 << 20, f);
        let mut pos = 0;
        let mut code = Vec::new();
        while end - pos >= 36 {
            let mut hash = [0; 32];
            let mut n = [0; 4];
            r.read_exact(&mut hash)?;
            r.read_exact(&mut n)?;
            let n = u32::from_be_bytes(n);
            if n as usize > MAX_CODE {
                return corrupt(format!("oversize bytecode at {pos}"));
            }
            if end - pos < 36 + u64::from(n) {
                break;
            }
            code.resize(n as usize, 0);
            r.read_exact(&mut code)?;
            if keccak256(&code) != hash {
                return corrupt(format!("bytecode hash at {pos}"));
            }
            if self.index.insert(hash, (seed, pos + 36, n)).is_some() {
                return corrupt(format!("duplicate bytecode at {pos}"));
            }
            pos += 36 + u64::from(n);
        }
        if pos != end {
            if seed {
                return corrupt(format!("truncated code.bin at {pos}"));
            }
            // New code is synced before the block WAL. An incomplete append has no commit.
            f.set_len(pos)?;
            f.sync_data()?;
        }
        Ok(())
    }

    pub(super) fn verify(&self, codes: &[(H256, Vec<u8>)], end: &mut u64) -> Result<()> {
        for (hash, code) in codes {
            check(hash, code)?;
            let Some(&(seed, pos, n)) = self.index.get(hash) else {
                return corrupt("WAL bytecode missing from code.delta");
            };
            if !seed {
                *end = (*end).max(pos + u64::from(n));
            }
        }
        Ok(())
    }

    // A crash between the code sync and WAL append must not hide new code from re-execution.
    pub(super) fn recover(&mut self, end: u64) -> Result<()> {
        if end > self.len {
            return corrupt("code.delta shorter than recovery anchor");
        }
        if end < self.len {
            self.index.retain(|_, (seed, pos, n)| *seed || *pos + u64::from(*n) <= end);
            self.delta.set_len(end)?;
            self.delta.sync_data()?;
            self.len = end;
        }
        Ok(())
    }

    pub(super) fn hashes(&self) -> impl Iterator<Item = &H256> {
        self.index.keys()
    }

    pub(super) fn get(&self, hash: &H256) -> Result<Option<Arc<[u8]>>> {
        if *hash == EMPTY_CODE {
            return Ok(Some(Arc::from([])));
        }
        let Some(&(seed, pos, n)) = self.index.get(hash) else { return Ok(None) };
        let f = if seed { &self.seed } else { &self.delta };
        let mut code = vec![0; n as usize];
        f.read_exact_at(&mut code, pos)?;
        check(hash, &code)?;
        Ok(Some(code.into()))
    }

    pub(super) fn insert(&mut self, codes: &[(H256, Vec<u8>)]) -> Result<()> {
        if codes.is_empty() {
            return Ok(());
        }
        let mut pos = self.len;
        for (hash, code) in codes {
            if !self.index.contains_key(hash) {
                write(&mut self.delta, hash, code)?;
                self.index.insert(*hash, (false, pos + 36, code.len() as u32));
                pos += 36 + code.len() as u64;
            }
        }
        if self.len != pos {
            self.delta.sync_data()?;
            self.len = pos;
        }
        Ok(())
    }
}
