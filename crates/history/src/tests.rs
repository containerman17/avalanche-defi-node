use super::*;

fn block(n: u8, timestamp: u64) -> Block {
    Block {
        height: n as u64,
        hash: [n; 32],
        parent_hash: [n - 1; 32],
        root: [123; 32],
        id: [n + 100; 32],
        parent_id: [n + 99; 32],
        timestamp,
        parent_time: timestamp - 1,
        parent_proposer_time: timestamp - 1,
        p_height: 7,
        validators: vec![([3; 20], 50)],
        wrapped: vec![200, n, 0, 1],
        inner: vec![n, 0],
        ..Default::default()
    }
}

#[test]
fn first_old_wins_across_a_wipe_and_rolled_weeks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = [2; 20];
    let slot = [11; 32];
    let acct = Account { nonce: 4, multicoin: true, ..Default::default() };
    let monday = 4 * 86_400;
    let one = block(10, monday - 2);
    let two = block(11, monday - 1);
    let three = block(12, monday);
    let h = History::open(dir.path())?;
    h.append(&one, &[], &[Change::Account(a, None)])?;
    h.append(
        &two,
        &[],
        &[
            Change::WipedSlot(a, slot_hash(&slot), [1; 32]),
            Change::Slot(a, slot, [0; 32]),
            Change::Account(a, Some(acct.clone())),
            Change::Account(a, None),
        ],
    )?;
    h.append(&three, &[], &[Change::Slot(a, slot, [2; 32])])?;
    assert_eq!(h.ranges().len(), 2);
    drop(h);
    let h = History::open(dir.path())?;
    assert_eq!(h.first(), Some(10));
    assert_eq!(h.head(), Some((12, three.hash)));
    assert_eq!(h.block_by_hash(one.hash)?, Some(one.clone()));
    assert_eq!(h.block(11)?, Some(two.clone()));
    assert_eq!(h.block(12)?, Some(three));
    h.append(&two, &[], &[Change::Slot(a, slot, [9; 32])])?;
    assert_eq!(h.slot_after(a, slot, 10, 12)?, Some([1; 32]));
    assert_eq!(h.slot_after(a, slot, 11, 12)?, Some([2; 32]));
    assert_eq!(h.slot_after(a, slot, 10, 10)?, None);
    assert_eq!(h.slot_after(a, [99; 32], 10, 12)?, None);
    assert_eq!(h.account_after(a, 9, 12)?, Some(None));
    assert_eq!(h.account_after(a, 10, 12)?, Some(Some(acct)));
    assert!(h.slot_after(a, slot, 8, 12).is_err());
    assert!(h.slot_after(a, slot, 11, 13).is_err());
    assert!(h.append(&Block { id: [0; 32], ..one }, &[], &[]).is_err());
    assert!(h.append(&block(14, monday + 2), &[], &[]).is_err());
    Ok(())
}

#[test]
fn exact_logs_in_order_and_empty_blocks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let h = History::open(dir.path())?;
    let a = [1; 20];
    let b = [2; 20];
    let topic = [4; 32];
    let log = |address, topics| Log { address, topics, data: vec![9] };
    let receipt = |id, logs| Receipt { hash: [id; 32], status: true, logs, ..Default::default() };
    let first = receipt(1, vec![log(a, vec![[1; 32]]), log(b, vec![topic]), log(a, vec![[1; 32], topic])]);
    let second = receipt(2, vec![log(a, vec![topic]), log(a, vec![topic])]);
    let third = receipt(3, vec![log(a, vec![topic])]);
    let monday = 4 * 86_400;
    h.append(&block(9, monday - 2), &[first, second], &[])?;
    h.append(&block(10, monday - 1), &[], &[])?;
    h.append(&block(11, monday), std::slice::from_ref(&third), &[])?;
    drop(h);
    let h = History::open(dir.path())?;
    let filter = LogFilter { addresses: vec![a, [99; 20]], topics: vec![vec![topic, [55; 32]]] };
    let mut hits = vec![];
    h.visit_logs(9, 11, &filter, |r, i, _| {
        hits.push((r.height, r.index, i));
        Ok(())
    })?;
    assert_eq!(hits, [(9, 1, 3), (9, 1, 4), (11, 0, 0)]);
    assert!(h.receipts(10)?.unwrap().is_empty());
    assert_eq!(h.transaction([2; 32])?.unwrap().first_log, 3);
    assert_eq!(h.transaction([3; 32])?.unwrap().receipt, third);
    assert_eq!(h.receipts(11)?.unwrap().len(), 1);
    assert!(h.transaction([5; 32])?.is_none());
    Ok(())
}

#[test]
fn rejected_batch_stays_invisible_and_missing_week_is_an_error() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let h = History::open(dir.path())?;
    let monday = 4 * 86_400;
    let one = block(1, monday - 1);
    h.append(&one, &[], &[])?;
    let mut two = block(2, monday);
    two.parent_hash = [0; 32];
    assert!(h.append(&two, &[], &[]).is_err());
    let bad = Receipt { gas_used: 100, ..Default::default() };
    assert!(h.append(&block(2, monday), &[bad], &[]).is_err());
    drop(h);
    let h = History::open(dir.path())?;
    assert_eq!(h.head(), Some((1, one.hash)));
    h.append(&block(2, monday), &[], &[])?;
    h.append(&Block { parent_time: monday, ..block(3, monday + 7 * 86_400) }, &[], &[])?;
    let middle = h.ranges()[1].path.clone();
    drop(h);
    fs::remove_dir_all(middle)?;
    assert!(History::open(dir.path()).is_err());
    Ok(())
}

#[test]
fn journal_survives_exit_without_close() -> Result<()> {
    const CHILD: &str = "ADN_HISTORY_TEST_CHILD";
    if let Some(dir) = std::env::var_os(CHILD) {
        let h = History::open(dir)?;
        h.append(&block(1, 1), &[], &[])?;
        h.append(&block(2, 2), &[Receipt::default()], &[Change::Slot([1; 20], [2; 32], [3; 32])])?;
        // Bypass database destructors immediately after the Firewood barrier.
        std::process::exit(42);
    }
    let dir = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "tests::journal_survives_exit_without_close"])
        .env(CHILD, dir.path())
        .status()?;
    assert_eq!(status.code(), Some(42));
    let h = History::open(dir.path())?;
    assert_eq!(h.head(), Some((2, [2; 32])));
    assert_eq!(h.transaction([0; 32])?.unwrap().height, 2);
    assert_eq!(h.slot_after([1; 20], [2; 32], 1, 2)?, Some([3; 32]));
    Ok(())
}
