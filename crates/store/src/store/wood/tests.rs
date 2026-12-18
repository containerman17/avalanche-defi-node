use super::*;
use crate::{keccak::keccak256, sim::Model, AccountWrite};
use std::io::Write;

fn fixture() -> (tempfile::TempDir, Config) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let hash = keccak256(b"fixture");
    let db = firewood::open(dir.join("firewood"), Ethereum, DbConfig::builder().build()).unwrap();
    db.close().unwrap();
    fs::write(dir.join("code.bin"), []).unwrap();
    let json = serde_json::json!({
        "height": 1, "hash": hex(&hash), "network_id": 1, "root": hex(&EMPTY_ROOT), "code_bytes": 0
    });
    fs::write(dir.join("checkpoint.json"), json.to_string()).unwrap();
    let cfg = Config::existing(dir).unwrap();
    (tmp, cfg)
}

fn block(n: u64, change: AcctChange, wipe: bool, slots: &[(u8, u8)]) -> BlockWrites {
    let mut aw = AccountWrite::by_addr(&[1; 20], change);
    aw.wipe_storage = wipe;
    for &(k, v) in slots {
        aw.set_slot(&[k; 32], [v; 32]);
    }
    BlockWrites {
        height: n,
        block_hash: keccak256(&n.to_be_bytes()),
        accounts: vec![aw],
        codes: vec![],
    }
}

fn contract() -> BlockWrites {
    let code = vec![0x60, 1, 0x55];
    let code_hash = keccak256(&code);
    let acct = Account {
        nonce: 12,
        multicoin: true,
        balance: [0xfe; 32],
        code_hash,
    };
    let mut w = block(2, AcctChange::Set(acct), false, &[(1, 5), (2, 7)]);
    w.codes.push((code_hash, code));
    w
}

#[cfg(feature = "dense-snapshots")]
#[test]
fn import_skipped_base_and_follow() -> Result<()> {
    use crate::base::{AcctRec, Base, Writer};
    use crate::sim::{Gen, GenCfg};
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("base.bin");
    let mut gen = Gen::new(
        214,
        GenCfg {
            delete_pct: 8,
            resurrect_pct: 90,
            ..Default::default()
        },
    );
    let mut m = gen.initial(200, 6, 1, 2000);
    let mut writer = Writer::create(&path, m.accts.len() as u64)?;
    for (&hash, &(acct, ref slots)) in &m.accts {
        writer.add_account(&AcctRec {
            hash,
            acct,
            storage_root: Model::storage_root(slots),
        })?;
        for (slot, value) in slots {
            writer.add_slot(&hash, slot, value)?;
        }
    }
    for (h, c) in &m.codes {
        writer.add_code(h, c)?;
    }
    writer.finish(true, 1, 64, keccak256(b"base"), m.state_root(true))?;
    let base = Base::open(&path)?;
    let dest = tmp.path().join("seed");
    let w = gen.block(&m, 65);
    m.apply(&w);
    let bad = tmp.path().join("bad");
    assert!(matches!(
        Store::convert_firewood(&base, &[([0; 32], w.clone())], &bad),
        Err(Error::RootMismatch { .. })
    ));
    assert!(!bad.join("checkpoint.json").exists());
    Store::convert_firewood(&base, &[(m.state_root(true), w)], &dest)?;
    assert!(Store::convert_firewood(&base, &[], &dest).is_err());
    let cfg = Config::existing(&dest)?;
    let mut s = Store::open(cfg.clone())?;
    assert_eq!(s.height(), 65);
    assert_eq!(s.root(), m.state_root(true));
    for n in 66..=105 {
        let w = gen.block(&m, n);
        m.apply(&w);
        let root = m.state_root(true);
        let sp = s.spec(None, &w)?;
        assert_eq!(sp.root, root, "spec {n}");
        assert_eq!(s.publish_final(&w, Some(root), [n; 5], |_| Ok(()))?, root, "final {n}");
        if n % 10 == 0 {
            s.close()?;
            s = Store::open(cfg.clone())?;
            assert_eq!(s.root(), root);
        }
    }
    let at = s.at(None);
    for (key, (acct, slots)) in &m.accts {
        assert_eq!(at.account_hashed(key)?, Some(*acct));
        assert_eq!(at.storage_root_hashed(key)?, Model::storage_root(slots));
        for (sk, v) in slots {
            assert_eq!(at.storage_hashed(key, sk)?, *v);
        }
    }
    for (h, bytes) in &m.codes {
        assert_eq!(&*at.code(h)?.unwrap(), bytes);
    }
    s.close()
}

#[test]
fn publication_precedes_sync_and_pins_exact_revision() -> Result<()> {
    let (_tmp, cfg) = fixture();
    let mut s = Store::open(cfg.clone())?;
    assert!(Store::open(cfg.clone()).is_err());
    let registry = s.finalized();
    let w = contract();
    let key = w.accounts[0].key;
    let (hash, code) = &w.codes[0];
    let mut m = Model::default();
    m.apply(&w);
    let proposal = s.spec(None, &w)?;
    assert_eq!(proposal.root, m.state_root(true));
    assert!(registry.latest().account_hashed(&key)?.is_none());
    assert!(registry.get(2).is_none());
    assert_eq!(s.at(Some(&proposal)).storage(&[1; 20], &[2; 32])?, [7; 32]);
    assert!(s.publish_final(&w, Some([0; 32]), [2; 5], |_| panic!()).is_err());
    let mut pinned = None;
    s.publish_final(&w, Some(proposal.root), [2; 5], |v| {
        assert_eq!(v.height(), 2);
        assert_eq!(registry.latest().root(), proposal.root);
        assert_eq!(fs::metadata(cfg.dir.join("code.delta"))?.len(), 0);
        let read = registry.get(2).unwrap();
        assert_eq!(read.code(hash)?.as_deref(), Some(code.as_slice()));
        assert_eq!(read.account_hashed(&key)?, Some(m.accts[&key].0));
        assert_eq!(read.storage_root_hashed(&key)?, Model::storage_root(&m.accts[&key].1));
        pinned = Some(read);
        Ok(())
    })?;
    let pinned = pinned.unwrap();
    let wipe = block(3, AcctChange::None, true, &[(4, 3)]);
    m.apply(&wipe);
    s.publish_final(&wipe, Some(m.state_root(true)), [3; 5], |_| Ok(()))?;
    assert_eq!(pinned.storage(&[1; 20], &[1; 32])?, [5; 32]);
    assert_eq!(registry.latest().storage(&[1; 20], &[1; 32])?, [0; 32]);
    assert_eq!(registry.latest().storage(&[1; 20], &[4; 32])?, [3; 32]);
    assert!(registry.get(1).unwrap().code(hash)?.is_none());
    let mut hashes = Vec::new();
    pinned.for_each_code_hash(|h| {
        hashes.push(*h);
        Ok(())
    })?;
    assert_eq!(hashes, vec![*hash]);
    let mut accounts = Vec::new();
    pinned.for_each_account(&[], |a, _| {
        accounts.push(*a);
        Ok(())
    })?;
    assert_eq!(accounts, vec![key]);
    let mut slots = Vec::new();
    pinned.for_each_slot(&key, |a, k, v| {
        assert_eq!(*a, key);
        slots.push((*k, *v));
        Ok(())
    })?;
    assert_eq!(slots.len(), 2);
    assert!(slots.contains(&(keccak256(&[1; 32]), [5; 32])));
    assert!(slots.contains(&(keccak256(&[2; 32]), [7; 32])));
    assert!(wal::segments(&cfg.dir)?.is_empty());
    drop(pinned);
    drop(registry);
    s.close()?;
    let s = Store::open(cfg)?;
    assert_eq!(s.height(), 3);
    assert_eq!(s.root_at(2), Some(proposal.root));
    assert!(s.finalized().get(2).is_none());
    assert_eq!(s.code(hash)?.as_deref(), Some(code.as_slice()));
    s.close()
}

#[test]
fn repeated_root_restarts_at_latest_finalized_identity() -> Result<()> {
    let (_tmp, cfg) = fixture();
    let mut s = Store::open(cfg.clone())?;
    let w = contract();
    let root = s.publish_final(&w, None, [2; 5], |_| Ok(()))?;
    let later = block(3, AcctChange::None, false, &[]);
    s.publish_final(&later, Some(root), [3; 5], |_| Ok(()))?;
    assert_eq!(s.finalized().get(2).unwrap().block_hash(), w.block_hash);
    assert_eq!(s.finalized().latest().block_hash(), later.block_hash);
    s.close()?;
    let s = Store::open(cfg)?;
    assert_eq!(s.clock(), Some([3; 5]));
    assert_eq!(s.block_hash(), later.block_hash);
    assert_eq!(s.height(), 3);
    assert_eq!(s.root_at(2), Some(root));
    s.close()
}

#[test]
fn metadata_and_code_ahead_of_disk_after_interrupted_persistence() -> Result<()> {
    let (_tmp, cfg) = fixture();
    let path = cfg.dir.join("firewood/firewood.db");
    let old = cfg.dir.join("original");
    fs::copy(&path, &old)?;
    let mut s = Store::open(cfg.clone())?;
    let w = contract();
    let root = s.publish_final(&w, None, [2; 5], |_| Ok(()))?;
    s.close()?;
    fs::copy(old, path)?;
    for file in ["firewood.heads", "code.delta"] {
        fs::OpenOptions::new()
            .append(true)
            .open(cfg.dir.join(file))?
            .write_all(b"partial")?;
    }
    let mut s = Store::open(cfg.clone())?;
    assert_eq!(s.height(), 1);
    assert_eq!(fs::metadata(cfg.dir.join("code.delta"))?.len(), 0);
    assert_eq!(fs::metadata(cfg.dir.join("firewood.heads"))?.len(), 128);
    assert!(s.code(&w.codes[0].0)?.is_none());
    s.publish_final(&w, Some(root), [2; 5], |_| Ok(()))?;
    s.close()?;
    let s = Store::open(cfg)?;
    assert_eq!(s.root(), root);
    s.close()
}

#[test]
fn failed_archive_barrier_stops_writer() -> Result<()> {
    let (_tmp, cfg) = fixture();
    let mut s = Store::open(cfg.clone())?;
    let w = contract();
    assert!(s.publish_final(&w, None, [2; 5], |_| corrupt("archive sync")).is_err());
    assert!(s.publish_final(&w, None, [2; 5], |_| panic!()).is_err());
    assert!(s.close().is_err());
    let s = Store::open(cfg)?;
    assert_eq!(s.height(), 1);
    s.close()
}

#[test]
fn interrupted_after_revision_eviction() -> Result<()> {
    use std::process::Command;
    const CHILD: &str = "ADN_STORE_CRASH_FIXTURE";
    if let Some(path) = std::env::var_os(CHILD) {
        let mut s = Store::open(Config::existing(path)?)?;
        let views = s.finalized();
        let end = REVISIONS as u64 + 13;
        for n in 2..=end {
            let account = Account {
                nonce: n,
                balance: [0; 32],
                code_hash: EMPTY_CODE,
                multicoin: false,
            };
            let w = block(n, AcctChange::Set(account), false, &[]);
            s.publish_final(&w, None, [n; 5], |_| Ok(()))?;
        }
        assert_eq!(views.oldest(), 14);
        assert_eq!(views.get(14).unwrap().account(&[1; 20])?.unwrap().nonce, 14);
        assert!(views.get(13).is_none());
        // Skip the DB destructor, which would flush the entire pending queue.
        std::process::exit(37);
    }

    let (_tmp, cfg) = fixture();
    let status = Command::new(std::env::current_exe()?)
        .env(CHILD, &cfg.dir)
        .args(["--exact", "store::wood::tests::interrupted_after_revision_eviction"])
        .status()?;
    assert_eq!(status.code(), Some(37));
    let s = Store::open(cfg)?;
    let h = s.height();
    assert!(h > 1);
    assert_eq!(s.account(&[1; 20])?.unwrap().nonce, h);
    assert_eq!(s.clock(), Some([h; 5]));
    assert_eq!(s.block_hash(), keccak256(&h.to_be_bytes()));
    assert!(s.finalized().get(h - 1).is_none());
    s.close()
}
