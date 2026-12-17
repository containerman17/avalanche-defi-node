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
    assert_eq!(s.base_height(), 3);
    assert_eq!(s.storage_root_hashed(&key)?, EMPTY_ROOT);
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
    assert!(!cfg.dir.join(wal::seg_name(2)).exists());
    let s = Store::open(cfg)?;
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
    wal.append(&[0xaa; 32], &contract())?;
    wal.close()?;
    assert!(matches!(Store::open(cfg.clone()), Err(Error::RootMismatch { .. })));
    let db = firewood::open(dir.join("firewood"), Ethereum, DbConfig::builder().create_if_missing(false).build())?;
    assert_eq!(root(db.root_hash())?, EMPTY_ROOT);
    db.close()?;
    Ok(())
}
