//! Existing databases reopen from a Firewood checkpoint or flat MANIFEST and the recovery log.
//! Only an empty directory imports a legacy snapshot file.

use anyhow::{ensure, Context, Result};
use std::path::Path;
use store::snapshot::{self, SnapHeader};
use store::{Config, Store};

/// Bytes the start warm-up may read (an edge has 15 GB of RAM for a 19 GB Fuji base).
pub const WARM_BUDGET: u64 = 4 << 30;

/// The daily trigger's period (`--fold-daily`), seconds.
pub const DAY: u64 = 86400;

pub fn snap_header(p: &Path) -> Result<SnapHeader> {
    use std::io::Read;
    let mut b = vec![0u8; 512];
    std::fs::File::open(p).with_context(|| p.display().to_string())?.read_exact(&mut b)?;
    Ok(SnapHeader::decode(&b)?)
}

/// The store, and the snapshot's header when it was imported just now (the run checks its
/// header block on the way; on a reopened db those checks were done by the first run).
/// `every_block` (flag `--replay-check-every-block`): the restart replay applies and checks
/// every logged block one by one (slow); else it merges each epoch's writes and checks the
/// root once per epoch end.
pub fn open_db(snap: &Path, db: &Path, every_block: bool) -> Result<(Store, Option<SnapHeader>)> {
    let (mut cfg, h) = if Config::is_firewood_dir(db)? || db.join("MANIFEST").exists() {
        (Config::existing(db)?, None)
    } else {
        let h = snap_header(snap)?;
        let mut cfg = Config::new(db);
        cfg.five_fields = h.five_fields;
        cfg.network_id = h.network_id as u64;
        let t = std::time::Instant::now();
        let r = snapshot::import(snap, &cfg)?;
        println!("IMPORT {}: height {} root {} in {:.1} s ({} accounts, {} slots, {} codes)", snap.display(), h.exec_height, store::hex(&h.state_root), t.elapsed().as_secs_f64(), r.header.n_accounts, r.header.n_slots, r.header.n_codes);
        (cfg, Some(h))
    };
    cfg.replay_every_block = every_block;
    let t = std::time::Instant::now();
    let s = Store::open(cfg)?;
    if s.is_firewood() {
        println!("OPEN {}: Firewood 9000 height {} root {} in {:.2} s, {} WAL blocks replayed", db.display(), s.height(), store::hex(&s.root()), t.elapsed().as_secs_f64(), s.replay.blocks);
        return Ok((s, None));
    }
    println!("OPEN {}: height {} root {} in {:.2} s, {} logged blocks replayed ({}){}", db.display(), s.height(), store::hex(&s.root()), t.elapsed().as_secs_f64(), s.stats.blocks, if every_block { "every block checked" } else { "merged, root checked per epoch" }, if h.is_none() { " (existing db: base + log, snapshot not read)" } else { "" });
    println!("OPEN {}", s.replay);
    // the page cache before the first block: the base pages of the keys written since the
    // base (knob "nowarm" turns it off for A/B timing only)
    // a restart finds the base warm (the page cache outlives the process): what the warm-up
    // would read is what the running node let go, and it pushes hot pages out (measured
    // 2026-12-02: 3.0 of 11.7 GB of resident base pages lost at a restart), so it runs only
    // on a cold cache (a reboot, a new db)
    let resident = s.base_resident_bytes();
    if resident >= WARM_BUDGET {
        println!("WARM skipped: {} MB of the base in the page cache (cold below {} MB)", resident >> 20, WARM_BUDGET >> 20);
    } else if !store::knob::on("nowarm") {
        let w = s.warm(WARM_BUDGET)?;
        println!("WARM {} accounts, {} slots, {} contracts: keys {} MB planned {} MB read, whole contracts {} MB planned {} MB read, {:.2} s", w.accts, w.slots, w.contracts, w.keys.0 >> 20, w.keys.1 >> 20, w.whole.0 >> 20, w.whole.1 >> 20, w.ms / 1e3);
    }
    Ok((s, h))
}

/// SAE identifies the state by settled height. An unrelated or skipped height cannot seed execution.
pub(crate) fn check_firewood(s: &Store, net: sae::net::Net, headers: &std::collections::BTreeMap<u64, sae::header::CHeader>) -> Result<bool> {
    if !s.is_firewood() {
        return Ok(true);
    }
    let n = s.height();
    ensure!(s.config().network_id == net.config().network_id as u64, "Firewood checkpoint network differs from {}", net.name());
    let parent = alloy_primitives::B256::from(s.block_hash());
    ensure!(headers.get(&n).is_some_and(|h| h.number == n && h.hash() == parent), "Firewood block hash mismatch at {n}");
    if !s.firewood_checkpoint() {
        return Ok(true);
    }
    settled_checkpoint(n, parent, s.root(), headers)
}

// A restart must still check delayed roots between the last settlement and the reopened head.
pub(crate) fn initial_verified(s: &Store, head: &sae::header::CHeader, flat: u64) -> Result<u64> {
    if !s.is_firewood() {
        return Ok(flat);
    }
    let owner = sae::settle::root_owner(head);
    if owner <= s.base_height() {
        return Ok(s.base_height());
    }
    let ours = s.root_at(owner).with_context(|| format!("no Firewood root for settlement {owner} in {}", head.number))?;
    ensure!(ours == head.root.0, "wrong state root after block {owner} (restart header {})", head.number);
    Ok(owner)
}

fn settled_checkpoint(n: u64, mut parent: alloy_primitives::B256, root: store::H256, headers: &std::collections::BTreeMap<u64, sae::header::CHeader>) -> Result<bool> {
    for i in n + 1..=n + 64 {
        let Some(h) = headers.get(&i) else { return Ok(false) };
        ensure!(h.number == i && h.parent_hash == parent, "Firewood checkpoint: broken chain at block {i}");
        let owner = sae::settle::root_owner(h);
        ensure!(owner <= n, "no accepted header settles Firewood checkpoint {n} (skipped at {i})");
        if owner == n {
            ensure!(h.root.0 == root, "wrong state root after block {n} (Firewood checkpoint, header {i})");
            println!("FIREWOOD checkpoint {n} settled by {i} root {}", h.root);
            return Ok(true);
        }
        parent = h.hash();
    }
    anyhow::bail!("no settlement for Firewood checkpoint {n} within 64 blocks")
}

/// `--keep-days-history N` when absent (keep every sealed log section).
pub const KEEP_DAYS_DEFAULT: u64 = 99999;

/// `--keep-days-history N` (days, default 99999): 0 = pruned (no archive mode: a log
/// section the base passed is deleted at the fold commit); above 0 = archive mode (log
/// records keep old values and block bytes, sealed sections are kept with a side index)
/// with the history trim: a sealed section at or below the base whose last block is more
/// than N days of block time older than the newest block is deleted. `--archive` (the old
/// switch) is accepted and changes nothing.
pub fn keep_days(a: &[String]) -> Result<u64> {
    let flag = |k: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1));
    if a.iter().any(|x| x == "--archive") {
        println!("ARCHIVE: --archive is deprecated and changes nothing: --keep-days-history N decides (0 = pruned, default {KEEP_DAYS_DEFAULT} = keep all)");
    }
    Ok(flag("--keep-days-history").map(|x| x.parse()).transpose().context("--keep-days-history")?.unwrap_or(KEEP_DAYS_DEFAULT))
}

/// Archive mode from `--keep-days-history` (`keep_days`), with the layout flags
/// `--section-every N` (a cut of the log into a new section, without a fold, at the next
/// epoch end after N blocks; default 60000, 0 = none) and `--archive-dir DIR` (sealed
/// sections at or below the committed base move there; default none). `--fold-every` stays
/// the fold trigger (the caller's). Returns whether archive mode is on.
pub fn archive_on(s: &mut Store, a: &[String]) -> Result<bool> {
    let days = keep_days(a)?;
    if days == 0 {
        println!("ARCHIVE off (--keep-days-history 0, pruned): a log section the base passed is deleted at the fold commit");
        return Ok(false);
    }
    let flag = |k: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1));
    let every: u64 = flag("--section-every").map(|x| x.parse()).transpose().context("--section-every")?.unwrap_or(60000);
    let adir = flag("--archive-dir").map(std::path::PathBuf::from);
    s.set_sections(every, adir.clone());
    s.set_history(days.saturating_mul(DAY), store::archive::TimeOf(Some(std::sync::Arc::new(|raw: &[u8]| sae::header::decode_head(raw).ok().map(|(h, _)| h.time)))));
    s.set_archive(true)?;
    println!("ARCHIVE on: sealed log sections kept with side indexes, {days} days of block time (--keep-days-history), a section every {every} blocks (0 = folds only){}", adir.map(|d| format!(", sealed sections at or below the base moved to {}", d.display())).unwrap_or_default());
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn checkpoint_requires_linked_exact_settlement() -> Result<()> {
        use alloy_primitives::B256;
        use sae::header::CHeader;
        let parent = B256::from([1; 32]);
        let root = [2; 32];
        let mut a = CHeader {
            number: 101, parent_hash: parent, settled_height: Some(98), settled_gas_unix: Some(1),
            settled_gas_numerator: Some(0), settled_excess: Some(0), ..Default::default()
        };
        let mut headers = std::collections::BTreeMap::from([(101, a.clone())]);
        assert!(!settled_checkpoint(100, parent, root, &headers)?);
        a.parent_hash = a.hash();
        a.number = 102;
        a.root = root.into();
        a.settled_height = Some(100);
        headers.insert(102, a.clone());
        assert!(settled_checkpoint(100, parent, root, &headers)?);
        assert!(settled_checkpoint(100, parent, [0; 32], &headers).is_err());
        a.settled_height = Some(101);
        headers.insert(102, a.clone());
        assert!(settled_checkpoint(100, parent, root, &headers).is_err());
        a.parent_hash = parent;
        a.settled_height = Some(100);
        headers.insert(102, a);
        assert!(settled_checkpoint(100, parent, root, &headers).is_err());
        Ok(())
    }

    #[test]
    fn keep_days_mapping() {
        assert_eq!(keep_days(&args(&[])).unwrap(), KEEP_DAYS_DEFAULT, "absent: keep all");
        assert_eq!(keep_days(&args(&["--archive"])).unwrap(), KEEP_DAYS_DEFAULT, "--archive alone: keep all");
        assert_eq!(keep_days(&args(&["--keep-days-history", "0"])).unwrap(), 0, "pruned");
        assert_eq!(keep_days(&args(&["--archive", "--keep-days-history", "45"])).unwrap(), 45);
        assert!(keep_days(&args(&["--keep-days-history", "x"])).is_err());
    }
}

/// The fold triggers: `--fold-mem-mb N` (the memory gate: a fold is requested when the live
/// overlay's estimated bytes pass N MB; default 256, 0 = off) and `--fold-log-mb N` (the
/// log gate: a fold when the log sections in the db dir above the base pass N MB; default
/// 4096, 0 = off) are set on the store; `--fold-every N` (an extra trigger every N blocks;
/// default 0 = none) is returned for the run loop. `--fold-daily` (off by default) sets the
/// daily trigger (period 86400 s, `Store::daily_due`): a fold when the applied block is less
/// than a day old by the wall clock and at least a day younger than the base's block, by
/// block times. A DIR/FOLD file asks for one fold.
/// Every flag fold_flags takes, for an embedder that refuses unknown flags. All take a
/// value except --fold-daily. The two --fold-hot ones are accepted and ignored (old units).
pub const FOLD_FLAGS: &[&str] = &["--fold-mem-mb", "--fold-log-mb", "--fold-every", "--access-log-min", "--fold-daily", "--fold-hot-min", "--fold-hot-mb"];

pub fn fold_flags(s: &mut Store, a: &[String]) -> Result<u64> {
    let flag = |k: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1));
    if s.is_firewood() {
        println!("FIREWOOD pruning enabled, flat base fold and access log flags inactive");
        return Ok(0);
    }
    let mb: u64 = flag("--fold-mem-mb").map(|x| x.parse()).transpose().context("--fold-mem-mb")?.unwrap_or(256);
    let log: u64 = flag("--fold-log-mb").map(|x| x.parse()).transpose().context("--fold-log-mb")?.unwrap_or(4096);
    let every: u64 = flag("--fold-every").map(|x| x.parse()).transpose().context("--fold-every")?.unwrap_or(0);
    let alog: u64 = flag("--access-log-min").map(|x| x.parse()).transpose().context("--access-log-min")?.unwrap_or(0);
    if alog > 0 {
        // one-off measuring tool: every base read of the block path in memory (60 s before a
        // fold request or the DIR/ACCESSLOG file), written to DIR/access-<t>.log N minutes
        // after the fold switch (or after the file)
        store::base::alog::enable(60, alog * 60);
        println!("ACCESS LOG on: armed by a fold request or DIR/ACCESSLOG, written {alog} min after the switch (or the file)");
    }
    // --fold-hot-min (and the older --fold-hot-mb) are accepted and ignored: the fold keeps
    // what the page cache holds
    println!("FOLD cache: a new base page stays cached when its source in the old base was cached before the merge read it");
    s.set_fold_mem(mb << 20);
    s.set_fold_log(log << 20);
    let daily = a.iter().any(|x| x == "--fold-daily");
    s.set_fold_age(if daily { DAY } else { 0 });
    let dl = if !daily {
        "off".to_string()
    } else {
        match s.base_time() {
            Some(t) => format!("on (base block time {t}, a fold at the first block less than a day old and at or after {})", t + DAY),
            None => "on (base block time unknown: a fold at the first block less than a day old)".to_string(),
        }
    };
    let mbs = |x: u64| if x > 0 { format!("{x} MB") } else { "off".into() };
    println!("FOLD triggers: memory gate {}, log gate {} (now {} MB above the base), every {}, daily {dl}, DIR/FOLD file", mbs(mb), mbs(log), s.log_bytes() >> 20, if every > 0 { format!("{every} blocks") } else { "off".into() });
    Ok(every)
}
