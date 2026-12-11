//! Ids of the last accepted C blocks, far below the block map (`KEEP_BELOW`).
//! Peers name old accepted ids in their Chits; without this set such an id
//! looked new: a discovery hit (the plan held 1 s, the proposer not polled),
//! a Get fan-out and an engine Get (ash 2026-12-02: about 2,600 an hour).
//! Key: the first 8 bytes of the id. The set persists as an append-only file
//! of 16-byte records `[key LE][height LE]`, so it is full right after a
//! restart.

use avanet::Id;
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// ids kept (about 1.8 days of blocks, 4 MB of RAM)
pub const ACC_IDS: usize = 1 << 17;

#[derive(Default)]
pub struct AccIds {
    cap: usize,
    order: VecDeque<u64>,
    map: HashMap<u64, u64>,
    path: Option<PathBuf>,
    file: Option<File>,
    /// records in the file
    recs: usize,
}

fn key(id: &Id) -> u64 {
    u64::from_le_bytes(id.0[..8].try_into().unwrap())
}

impl AccIds {
    /// The set in RAM only.
    pub fn new(cap: usize) -> AccIds {
        AccIds { cap, ..Default::default() }
    }

    /// The last `cap` records of `path` (a torn last record is dropped); the
    /// file is rewritten with only them. A file error leaves the set in RAM only.
    pub fn open(path: &Path, cap: usize) -> AccIds {
        let mut s = AccIds::new(cap);
        let data = std::fs::read(path).unwrap_or_default();
        for r in data.chunks_exact(16) {
            s.put(u64::from_le_bytes(r[..8].try_into().unwrap()), u64::from_le_bytes(r[8..].try_into().unwrap()));
        }
        s.path = Some(path.to_path_buf());
        s.rewrite();
        s
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The height of an accepted id, if it is in the set.
    pub fn height(&self, id: &Id) -> Option<u64> {
        self.map.get(&key(id)).copied()
    }

    pub fn insert(&mut self, id: &Id, height: u64) {
        let k = key(id);
        if self.map.get(&k) == Some(&height) {
            return;
        }
        self.put(k, height);
        if self.recs >= 2 * self.cap {
            return self.rewrite();
        }
        if let Some(f) = self.file.as_mut() {
            let mut r = [0u8; 16];
            r[..8].copy_from_slice(&k.to_le_bytes());
            r[8..].copy_from_slice(&height.to_le_bytes());
            if f.write_all(&r).is_err() {
                self.file = None;
            }
            self.recs += 1;
        }
    }

    fn put(&mut self, k: u64, height: u64) {
        if self.map.insert(k, height).is_none() {
            self.order.push_back(k);
        }
        while self.order.len() > self.cap {
            let old = self.order.pop_front().unwrap();
            self.map.remove(&old);
        }
    }

    /// The file holds exactly the set again (write a temp file, rename).
    fn rewrite(&mut self) {
        self.file = None;
        self.recs = 0;
        let Some(path) = self.path.clone() else { return };
        let mut buf = Vec::with_capacity(self.order.len() * 16);
        for k in &self.order {
            buf.extend_from_slice(&k.to_le_bytes());
            buf.extend_from_slice(&self.map[k].to_le_bytes());
        }
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, &buf).is_err() || std::fs::rename(&tmp, &path).is_err() {
            println!("ACCIDS cannot write {}: in RAM only", path.display());
            return;
        }
        self.file = OpenOptions::new().append(true).open(&path).ok();
        self.recs = self.order.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u64) -> Id {
        let mut b = [7u8; 32];
        b[..8].copy_from_slice(&n.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        Id(b)
    }

    #[test]
    fn keeps_the_last_cap_ids_and_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("accids-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("accepted-ids");
        let _ = std::fs::remove_file(&path);
        let mut s = AccIds::open(&path, 100);
        assert!(s.is_empty());
        for h in 1..=250u64 {
            s.insert(&id(h), h);
        }
        assert_eq!(s.len(), 100);
        assert_eq!(s.height(&id(250)), Some(250));
        assert_eq!(s.height(&id(151)), Some(151));
        assert_eq!(s.height(&id(150)), None);
        // the file was compacted at 2 x cap records, never above
        assert!(std::fs::metadata(&path).unwrap().len() <= 200 * 16);
        // a torn record at the end (crash in a write) is dropped
        drop(s);
        OpenOptions::new().append(true).open(&path).unwrap().write_all(&[1, 2, 3]).unwrap();
        let mut s = AccIds::open(&path, 100);
        assert_eq!(s.len(), 100);
        assert_eq!(s.height(&id(250)), Some(250));
        assert_eq!(s.height(&id(150)), None);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 100 * 16);
        s.insert(&id(251), 251);
        drop(s);
        let s = AccIds::open(&path, 100);
        assert_eq!((s.height(&id(251)), s.height(&id(151)), s.height(&id(152))), (Some(251), None, Some(152)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_file_keeps_the_set_in_ram() {
        let mut s = AccIds::open(Path::new("/nonexistent-dir/x/accepted-ids"), 4);
        s.insert(&id(1), 1);
        assert_eq!(s.height(&id(1)), Some(1));
    }
}
