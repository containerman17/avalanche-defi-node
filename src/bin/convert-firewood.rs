//! Offline conversion from a frozen flat base and the first sealed section after it.
use anyhow::{bail, ensure, Context, Result};
use std::{env, fs::File, io::Read, path::Path};
use store::{base::Base, wal, BlockWrites, Store, H256};

// SAE may skip H. Bind the new checkpoint to the first exact settlement at or above H.
fn settlement(base: &Base, path: &Path) -> Result<Vec<(H256, BlockWrites)>> {
    let start = base.h.height;
    let mut parent = base.h.block_hash;
    let mut bytes = Vec::new();
    File::open(path)?.take(64 << 20).read_to_end(&mut bytes)?;
    let mut after = Vec::new();
    let mut pos = 0;
    for n in start + 1..=start + 64 {
        let rec = wal::raw_at(&bytes, pos).with_context(|| format!("need a valid archive record for {n}"))?;
        let raw = rec.v2.context("need v2 records with block bytes")?.1;
        let (h, hash) = sae::header::decode_head(raw)?;
        let (writes, used) = BlockWrites::decode(rec.writes)?;
        ensure!(used == rec.writes.len() && writes.height == n && writes.block_hash == hash.0, "wrong write record at {n}");
        ensure!(h.number == n && h.parent_hash.0 == parent, "broken chain at {n}");
        let owner = sae::settle::root_owner(&h);
        ensure!(owner < n, "need post-SAE headers");
        if owner >= start {
            after.truncate((owner - start) as usize);
            let root = after.last().map_or(base.h.state_root, |(root, _)| *root);
            ensure!(root == h.root.0, "archive root of {owner} differs from header {n}");
            println!("Header {n} settles {owner} at {}", h.root);
            return Ok(after);
        }
        after.push((rec.root, writes));
        parent = hash.0;
        pos += rec.size;
    }
    bail!("no settlement in first 64 successors of {start}")
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    let [_, input, successors, dest] = args.as_slice() else {
        bail!("usage: convert-firewood BASE.bin FIRST_SUCCESSOR.wal NEW_DIRECTORY");
    };
    let base = Base::open(Path::new(input))?;
    let tail = settlement(&base, Path::new(successors))?;
    Store::convert_firewood(&base, &tail, Path::new(dest))?;
    Ok(())
}
