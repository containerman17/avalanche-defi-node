//! Legacy segment decoder for the offline converter.
use crate::types::*;
use std::fs::File;
use std::path::{Path, PathBuf};

const MAGIC: u32 = 0x4c57_4e44; // "DNWL"
const MAGIC2: u32 = 0x3257_4e44; // "DNW2"

pub fn segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let n = e.file_name().to_string_lossy().to_string();
        if let Some(x) = n.strip_prefix("log-").and_then(|s| s.strip_suffix(".wal")) {
            if let Ok(h) = x.parse::<u64>() {
                v.push((h, e.path()));
            }
        }
    }
    v.sort();
    Ok(v)
}

pub fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// One record's parts (borrowed from the segment bytes).
pub struct RawRec<'a> {
    /// bytes of the whole record (header included)
    pub size: usize,
    pub root: H256,
    /// the BlockWrites encoding
    pub writes: &'a [u8],
    /// v2 only: the encoded old values and the raw block bytes
    pub v2: Option<(&'a [u8], &'a [u8])>,
}

/// The record at offset p: header, length and crc checked, parts split (not decoded).
pub fn raw_at(b: &[u8], p: usize) -> Option<RawRec<'_>> {
    if p + 12 > b.len() {
        return None;
    }
    let magic = u32::from_le_bytes(b[p..p + 4].try_into().unwrap());
    if magic != MAGIC && magic != MAGIC2 {
        return None;
    }
    let len = u32::from_le_bytes(b[p + 4..p + 8].try_into().unwrap()) as usize;
    if len < 32 || p + 12 + len > b.len() {
        return None;
    }
    let pl = &b[p + 12..p + 12 + len];
    if crc32c::crc32c(pl) != u32::from_le_bytes(b[p + 8..p + 12].try_into().unwrap()) {
        return None;
    }
    let root: H256 = pl[..32].try_into().unwrap();
    if magic == MAGIC {
        return Some(RawRec {
            size: 12 + len,
            root,
            writes: &pl[32..],
            v2: None,
        });
    }
    let mut q = 32;
    let mut part = || -> Option<&[u8]> {
        let n = u32::from_le_bytes(pl.get(q..q + 4)?.try_into().unwrap()) as usize;
        let x = pl.get(q + 4..q + 4 + n)?;
        q += 4 + n;
        Some(x)
    };
    let (w, o, r) = (part()?, part()?, part()?);
    if q != len {
        return None;
    }
    Some(RawRec {
        size: 12 + len,
        root,
        writes: w,
        v2: Some((o, r)),
    })
}
