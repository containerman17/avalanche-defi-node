//! The top file: the cut tries (account trie and every storage trie with a cut trie) as of
//! the base's height, so a restart does not rehash the base. Written temp + fsync + rename.
//! `magic 8 | height u64 | root 32 | n_tries u64 | tries... | crc32c u32` with each trie
//! `owner 32 | depth u8 | positions (n u8, kind u8, count u64, ref[n])`; the account trie
//! has owner = 32 x 0xff and comes first.

use crate::node::Pos;
use crate::trie::{level_off, CutTrie};
use crate::types::*;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

const MAGIC: &[u8; 8] = b"DNTOP001";
pub const ACCT_OWNER: H256 = [0xff; 32];

/// Streams the file in 8 MB steps (the mainnet top is about 500 MB; it is not built in
/// memory), the crc carried along.
pub fn write(path: &Path, height: u64, root: &H256, acct: &CutTrie, tries: &HashMap<H256, Arc<CutTrie>>) -> Result<()> {
    use std::io::Write;
    const STEP: usize = 8 << 20;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    let mut crc = 0u32;
    let mut b = Vec::with_capacity(STEP + 4096);
    let mut flush = |b: &mut Vec<u8>, f: &mut std::fs::File| -> Result<()> {
        crc = crc32c::crc32c_append(crc, b);
        f.write_all(b)?;
        b.clear();
        Ok(())
    };
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&height.to_le_bytes());
    b.extend_from_slice(root);
    b.extend_from_slice(&(1 + tries.len() as u64).to_le_bytes());
    let mut keys: Vec<&H256> = tries.keys().collect();
    keys.sort();
    for (owner, t) in std::iter::once((&ACCT_OWNER, acct)).chain(keys.into_iter().map(|k| (k, &*tries[k]))) {
        b.extend_from_slice(owner);
        b.push(t.depth);
        for p in &t.pos {
            b.push(p.n);
            b.push(p.kind);
            b.extend_from_slice(&p.count.to_le_bytes());
            b.extend_from_slice(p.rref());
            if b.len() >= STEP {
                flush(&mut b, &mut f)?;
            }
        }
    }
    flush(&mut b, &mut f)?;
    f.write_all(&crc.to_le_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    if let Some(d) = path.parent() {
        crate::wal::sync_dir(d)?;
    }
    Ok(())
}

pub struct Top {
    pub height: u64,
    pub root: H256,
    pub acct: CutTrie,
    pub tries: HashMap<H256, Arc<CutTrie>>,
}

pub fn read(path: &Path) -> Result<Top> {
    let b = std::fs::read(path)?;
    // read once (at open): its 500 MB would push hot base pages out of the page cache
    crate::wal::drop_cache(path);
    if b.len() < 60 || &b[..8] != MAGIC {
        return corrupt("top: magic");
    }
    let n = b.len() - 4;
    if crc32c::crc32c(&b[..n]) != u32::from_le_bytes(b[n..].try_into().unwrap()) {
        return corrupt("top: crc");
    }
    let height = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let root: H256 = b[16..48].try_into().unwrap();
    let cnt = u64::from_le_bytes(b[48..56].try_into().unwrap());
    let mut p = 56;
    let mut acct = None;
    let mut tries = HashMap::new();
    for i in 0..cnt {
        if p + 33 > n {
            return corrupt("top: truncated");
        }
        let owner: H256 = b[p..p + 32].try_into().unwrap();
        let depth = b[p + 32];
        p += 33;
        if depth > crate::trie::MAX_DEPTH {
            return corrupt("top: depth");
        }
        let np = level_off(depth as usize + 1);
        let mut pos = Vec::with_capacity(np);
        for _ in 0..np {
            if p + 10 > n {
                return corrupt("top: truncated");
            }
            let (ln, kind) = (b[p], b[p + 1]);
            let count = u64::from_le_bytes(b[p + 2..p + 10].try_into().unwrap());
            p += 10;
            if ln > 32 || p + ln as usize > n {
                return corrupt("top: position");
            }
            let mut x = Pos { r: [0; 32], n: ln, kind, count };
            x.r[..ln as usize].copy_from_slice(&b[p..p + ln as usize]);
            p += ln as usize;
            pos.push(x);
        }
        let t = CutTrie { depth, pos, memo: Default::default() };
        if i == 0 {
            if owner != ACCT_OWNER {
                return corrupt("top: account trie first");
            }
            acct = Some(t);
        } else {
            tries.insert(owner, Arc::new(t));
        }
    }
    if p != n {
        return corrupt("top: trailing bytes");
    }
    let acct = acct.ok_or(Error::Corrupt("top: no account trie".into()))?;
    if acct.root() != root {
        return corrupt("top: account trie root differs from its header");
    }
    Ok(Top { height, root, acct, tries })
}
