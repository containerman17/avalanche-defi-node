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
    let mut cfg = Config::existing(dir).unwrap();
    cfg.epoch = 1;
    cfg.section_max = 2;
    (tmp, cfg)
}

fn block(n: u64, change: AcctChange, wipe: bool, slots: &[(u8, u8)]) -> BlockWrites {
    let mut aw = AccountWrite::by_addr(&[1; 20], change);
    aw.wipe_storage = wipe;
    for &(k, v) in slots {
        aw.set_slot(&[k; 32], [v; 32]);
    }
    BlockWrites { height: n, block_hash: keccak256(&n.to_be_bytes()), accounts: vec![aw], codes: vec![] }
}

fn contract() -> BlockWrites {
    let code = vec![0x60, 1, 0x55];
    let code_hash = keccak256(&code);
    let acct = Account { nonce: 12, multicoin: true, balance: [0xfe; 32], code_hash };
    let mut w = block(2, AcctChange::Set(acct), false, &[(1, 5), (2, 7)]);
    w.codes.push((code_hash, code));
    w
}

#[test]
fn forks_wipes_and_archive() -> Result<()> {
    let (_tmp, mut cfg) = fixture();
    cfg.archive = true;
    let archive_dir = cfg.dir.join("history");
    fs::create_dir(&archive_dir)?;
    cfg.archive_dir = Some(archive_dir.clone());
    let mut s = Store::open(cfg.clone())?;
    assert!(Store::open(cfg.clone()).is_err());
    let w = contract();
    let key = w.accounts[0].key;
    let mut model = Model::default();
    model.apply(&w);
    let p = s.spec(None, &w)?;
    assert_eq!(p.root, model.state_root(true));
    assert_eq!(s.at(Some(&p)).storage_root_hashed(&key)?, Model::storage_root(&model.accts[&key].1));
    let wiped = block(3, AcctChange::None, true, &[(1, 4), (1, 8)]);
    let deleted = block(3, AcctChange::Delete, false, &[]);
    let lost = s.spec(Some(&p), &deleted)?;
    assert_eq!(lost.root, EMPTY_ROOT);
    let early = s.spec_state(Some(&p), &wiped)?;
    assert!(!early.rooted);
    assert_eq!(s.at(Some(&early)).storage(&[1; 20], &[1; 32])?, [8; 32]);
    assert!(s.spec(Some(&early), &block(4, AcctChange::None, false, &[])).is_err());
    let child = s.spec(Some(&p), &wiped)?;
    s.set_head(Some(Arc::new(child.clone())));
    assert_eq!(s.storage(&[1; 20], &[2; 32])?, [0; 32]);
    assert!(s.at(None).account_hashed(&key)?.is_none());
    assert_eq!(s.code(&w.codes[0].0)?.unwrap().as_ref(), w.codes[0].1);
    s.set_head(None);
    assert_eq!(s.apply_block_raw(&w, b"a")?, p.root);
    assert!(s.spec(Some(&p), &wiped).is_err());
    model.apply(&wiped);
    assert_eq!(child.root, model.state_root(true));
    assert_eq!(s.apply_block_raw(&wiped, b"b")?, child.root);
    s.settle(3)?;
    assert_eq!(s.base_height(), 1);
    let cleared = block(4, AcctChange::None, false, &[(1, 0)]);
    model.apply(&cleared);
    assert_eq!(s.apply_block_raw(&cleared, b"c")?, model.state_root(true));
    assert_eq!(s.base_height(), 1);
    assert_eq!(s.storage_root_hashed(&key)?, EMPTY_ROOT);
    s.close()?;
    let mut s = Store::open(cfg.clone())?;
    s.settle(3)?;
    assert_eq!(s.base_height(), 3);
    s.wait_index()?;
    s.close()?;
    let path = archive_dir.join(wal::seg_name(2));
    assert!(archive::index_sane(&path));
    let bytes = fs::read(path)?;
    let r = wal::raw_at(&bytes, wal::raw_at(&bytes, 0).unwrap().size).unwrap();
    let (olds, raw) = r.v2.unwrap();
    assert_eq!(raw, b"b");
    for (slot, value) in [(1, 5), (2, 7)] {
        let k = archive::Key::Slot(key, keccak256(&[slot; 32]));
        assert_eq!(archive::old_value(&wiped, olds, &k)?, Some(archive::Value::Slot([value; 32])));
    }
    let s = Store::open(cfg)?;
    assert_eq!((s.height(), s.root()), (4, model.state_root(true)));
    let history = archive::Archive::at(&s)?;
    let slot = archive::Key::Slot(key, keccak256(&[1; 32]));
    for (n, v) in [(1, 0), (2, 5), (3, 8), (4, 0)] {
        assert_eq!(history.get(&slot, n)?, archive::Value::Slot([v; 32]));
    }
    assert_eq!(history.block_raw(3)?, b"b");
    assert_eq!(s.account_hashed(&key)?, Some(model.accts[&key].0));
    assert_eq!(s.code(&w.codes[0].0)?.unwrap().as_ref(), w.codes[0].1);
    s.close()
}

#[test]
fn recover_one_revision_behind_and_torn_tail() -> Result<()> {
    let (_tmp, cfg) = fixture();
    let db = cfg.dir.join("firewood/firewood.db");
    let prev = cfg.dir.join("saved");
    let mut s = Store::open(cfg.clone())?;
    let w = contract();
    s.apply_block(&w)?;
    s.close()?;
    fs::copy(&db, &prev)?;
    let mut s = Store::open(cfg.clone())?;
    let root = s.apply_block(&block(3, AcctChange::None, false, &[(1, 9)]))?;
    s.close()?;
    fs::copy(&prev, &db)?;
    let tail = cfg.dir.join(wal::seg_name(4));
    fs::OpenOptions::new().append(true).open(&tail)?.write_all(b"torn")?;
    let mut s = Store::open(cfg.clone())?;
    assert_eq!(s.replay.blocks, 1);
    assert_eq!(s.root(), root);
    assert_eq!(s.height(), 3);
    assert_eq!(s.storage(&[1; 20], &[1; 32])?, [9; 32]);
    assert_eq!(fs::metadata(&tail)?.len(), 0);
    s.settle(3)?;
    s.apply_block(&block(4, AcctChange::None, false, &[(1, 6)]))?;
    s.close()?;
    assert!(cfg.dir.join(wal::seg_name(2)).exists());
    let mut s = Store::open(cfg)?;
    s.settle(3)?;
    assert!(!s.cfg.dir.join(wal::seg_name(2)).exists());
    assert_eq!(s.replay.blocks, 0);
    assert_eq!(s.code(&w.codes[0].0)?.unwrap().as_ref(), w.codes[0].1);
    s.close()
}

#[test]
fn reject_foreign_seed_and_wrong_wal_root() -> Result<()> {
    let (_tmp, cfg) = fixture();
    let dir = &cfg.dir;
    fs::write(dir.join("MANIFEST"), b"flat")?;
    assert!(Store::open(cfg.clone()).is_err());
    fs::remove_file(dir.join("MANIFEST"))?;
    fs::write(dir.join("code.bin"), b"partial")?;
    assert!(Store::open(cfg.clone()).is_err());
    fs::write(dir.join("code.bin"), [])?;
    let mut s = Store::open(cfg.clone())?;
    let mut bad = contract();
    bad.codes[0].1[0] ^= 1;
    assert!(s.apply_block(&bad).is_err());
    assert_eq!(s.height(), 1);
    s.close()?;
    let mut wal = Wal::create(dir, 2)?;
    wal.append(&[0xaa; 32], &block(2, AcctChange::None, false, &[]))?;
    wal.close()?;
    assert!(matches!(Store::open(cfg.clone()), Err(Error::RootMismatch { .. })));
    let db = firewood::open(dir.join("firewood"), Ethereum, DbConfig::builder().create_if_missing(false).build())?;
    assert_eq!(root(db.root_hash())?, EMPTY_ROOT);
    db.close()?;
    Ok(())
}

#[test]
fn refused_root_and_bytecode_recovery() -> Result<()> {
    let (_tmp, cfg) = fixture();
    let path = cfg.dir.join("code.delta");
    let mut s = Store::open(cfg.clone())?;
    let w = contract();
    assert!(matches!(s.apply_final(&w, b"raw", Some([1; 32])), Err(Error::RootMismatch { .. })));
    assert_eq!(s.height(), 1);
    assert_eq!(s.root(), EMPTY_ROOT);
    assert_eq!(s.wal.as_ref().unwrap().bytes, 0);
    assert_eq!(fs::metadata(&path)?.len(), 0);
    let want = s.spec(None, &w)?.root;
    assert_eq!(s.apply_final(&w, b"raw", Some(want))?, want);
    s.close()?;
    let saved = fs::read(&path)?;
    let extra = b"uncommitted contract";
    let hash = keccak256(extra);
    let mut f = fs::OpenOptions::new().append(true).open(&path)?;
    code::write(&mut f, &hash, extra)?;
    f.write_all(b"torn")?;
    drop(f);
    let s = Store::open(cfg.clone())?;
    assert!(s.code(&hash)?.is_none());
    assert_eq!(fs::read(&path)?, saved);
    s.close()?;
    fs::write(&path, [])?;
    assert!(Store::open(cfg.clone()).is_err());
    fs::remove_file(&path)?;
    assert!(Store::open(cfg.clone()).is_err());
    fs::write(&path, &saved)?;
    let mut s = Store::open(cfg.clone())?;
    let same = block(3, AcctChange::None, false, &[]);
    assert_eq!(s.apply_block(&same)?, want);
    s.settle(3)?;
    s.close()?;
    let mut s = Store::open(cfg.clone())?;
    assert_eq!((s.height(), s.block_hash(), s.root()), (3, same.block_hash, want));
    assert_eq!(s.wood().unwrap().revisions[0], 3);
    s.apply_block(&block(4, AcctChange::None, false, &[(1, 12)]))?;
    s.settle(3)?;
    s.close()?;
    assert!(!cfg.dir.join(wal::seg_name(2)).exists());
    fs::write(&path, [])?;
    assert!(matches!(Store::open(cfg), Err(Error::Corrupt(msg)) if msg.contains("shorter")));
    Ok(())
}

#[cfg(feature = "dense-snapshots")]
#[test]
fn import_skipped_base_and_follow() -> Result<()> {
    use crate::base::{AcctRec, Base, Writer};
    use crate::sim::{Gen, GenCfg};
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("base.bin");
    let mut gen = Gen::new(214, GenCfg { delete_pct: 8, resurrect_pct: 90, ..Default::default() });
    let mut m = gen.initial(200, 6, 1, 2000);
    let mut writer = Writer::create(&path, m.accts.len() as u64)?;
    for (&hash, &(acct, ref slots)) in &m.accts {
        writer.add_account(&AcctRec { hash, acct, storage_root: Model::storage_root(slots) })?;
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
    assert!(matches!(Store::convert_firewood(&base, &[([0; 32], w.clone())], &bad), Err(Error::RootMismatch { .. })));
    assert!(!bad.join("checkpoint.json").exists());
    Store::convert_firewood(&base, &[(m.state_root(true), w)], &dest)?;
    assert!(Store::convert_firewood(&base, &[], &dest).is_err());
    let mut cfg = Config::existing(&dest)?;
    cfg.roots_kept = 4;
    cfg.epoch = 2;
    cfg.section_max = 6;
    let mut s = Store::open(cfg.clone())?;
    assert_eq!(s.height(), 65);
    assert_eq!(s.root(), m.state_root(true));
    for n in 66..=105 {
        let w = gen.block(&m, n);
        m.apply(&w);
        let root = m.state_root(true);
        let sp = s.spec(None, &w)?;
        assert_eq!(sp.root, root, "spec {n}");
        assert_eq!(s.apply_final(&w, &[], Some(root))?, root, "final {n}");
        s.settle(n - 2)?;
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
fn final_scans_match_flat_base_plus_overlay() -> Result<()> {
    let (_tmp, cfg) = fixture();
    let mut fw = Store::open(cfg)?;
    let mut model = Model::default();
    let w = contract();
    model.apply(&w);
    fw.apply_block(&w)?;
    let legacy = tempfile::tempdir()?;
    let path = legacy.path().join("seed");
    model.write_snapshot(&path, true, 2)?;
    let cfg = Config::new(legacy.path().join("flat"));
    crate::snapshot::import(&path, &cfg)?;
    let mut flat = Store::open(cfg)?;
    fn scan(s: &Store, m: &Model) -> Result<()> {
        let mut slots = BTreeMap::new();
        s.for_each_slot(&[], |a, k, v| {
            assert!(slots.insert((*a, *k), *v).is_none());
        })?;
        let want = m.accts.iter().flat_map(|(a, (_, ss))| ss.iter().map(|(k, v)| ((*a, *k), *v))).collect::<BTreeMap<_, _>>();
        assert_eq!(slots, want);
        for (owner, (_, values)) in &m.accts {
            let mut one = BTreeMap::new();
            s.for_each_slot(owner, |a, k, v| {
                assert_eq!(a, owner);
                one.insert(*k, *v);
            })?;
            assert_eq!(&one, values);
            let mut shard = BTreeMap::new();
            s.for_each_slot(&owner[..1], |a, k, v| {
                shard.insert((*a, *k), *v);
            })?;
            assert_eq!(shard, want.clone().into_iter().filter(|((a, _), _)| a[0] == owner[0]).collect());
        }
        let mut hashes = Vec::new();
        s.for_each_code_hash(|h| hashes.push(*h))?;
        hashes.sort();
        assert_eq!(hashes, m.codes.keys().copied().collect::<Vec<_>>());
        assert!(s.for_each_slot(&[0; 33], |_, _, _| unreachable!()).is_err());
        Ok(())
    }

    let mut update = block(3, AcctChange::None, false, &[(1, 0), (2, 4), (3, 3)]);
    let mut other = contract();
    other.accounts[0].key = keccak256(b"another owner");
    update.accounts.extend(other.accounts);
    update.codes = other.codes;
    let wiped = block(4, AcctChange::None, true, &[(22, 11)]);
    let deleted = block(5, AcctChange::Delete, false, &[]);
    for change in [update, wiped, deleted] {
        for s in [&mut fw, &mut flat] {
            let head = s.spec(None, &change)?;
            s.set_head(Some(Arc::new(head)));
            scan(s, &model)?;
            s.set_head(None);
            s.apply_block(&change)?;
        }
        model.apply(&change);
        assert_eq!(fw.root(), flat.root());
        scan(&fw, &model)?;
        scan(&flat, &model)?;
    }
    fw.close()?;
    flat.close()
}

#[test]
fn reopen_full_unsealed_section() -> Result<()> {
    let (_tmp, mut cfg) = fixture();
    cfg.archive = true;
    // Simulate exit after the last append but before cutting the section.
    cfg.section_max = 3;
    let mut s = Store::open(cfg.clone())?;
    s.apply_block_raw(&contract(), b"2")?;
    s.apply_block_raw(&block(3, AcctChange::None, false, &[(1, 8)]), b"3")?;
    s.close()?;
    cfg.section_max = 2;
    let mut s = Store::open(cfg.clone())?;
    assert_eq!(s.index_jobs.len(), 1);
    s.wait_index()?;
    assert_eq!(s.archive_failures(), 0);
    assert!(archive::index_sane(&cfg.dir.join(wal::seg_name(2))));
    assert_eq!(archive::Archive::at(&s)?.block_raw(3)?, b"3");
    s.close()
}

#[test]
fn retirement_counts_changed_roots_across_sections() -> Result<()> {
    let (_tmp, mut cfg) = fixture();
    cfg.section_max = 2;
    cfg.roots_kept = 2;
    let mut s = Store::open(cfg.clone())?;
    s.apply_block(&contract())?;
    s.apply_block(&block(3, AcctChange::None, false, &[(1, 9)]))?;
    s.settle(3)?;
    s.cfg.section_max = 10_000;
    let mut n = 3;
    for k in 0..DISK_GAP.get() {
        n += 1;
        if k % 5 == 0 {
            s.apply_block(&block(n, AcctChange::None, false, &[]))?;
            n += 1;
        }
        assert_eq!(s.base_height(), 1);
        s.apply_block(&block(n, AcctChange::None, false, &[(1, (k % 2 + 1) as u8)]))?;
    }
    assert_eq!(s.base_height(), 3);
    assert!(!cfg.dir.join(wal::seg_name(2)).exists());
    let tip = s.root();
    s.close()?;
    let s = Store::open(cfg)?;
    assert_eq!((s.height(), s.root(), s.replay.blocks), (n, tip, 0));
    s.close()
}
