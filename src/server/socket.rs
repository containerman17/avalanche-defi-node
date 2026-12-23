use super::Hub;
use crate::wire::*;
use anyhow::{bail, ensure, Context, Result};
use follower::TxOut;
use std::{
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::*},
        mpsc::{sync_channel, SyncSender},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const QUEUE: usize = 64 << 20;
const TICK: Duration = Duration::from_millis(20);

pub(super) struct Client {
    socket: UnixStream,
    out: SyncSender<Arc<[u8]>>,
    bytes: AtomicUsize,
    dead: AtomicBool,
}
impl Client {
    pub(super) fn stop(&self) {
        if !self.dead.swap(true, AcqRel) {
            let _ = self.socket.shutdown(Shutdown::Both);
        }
    }
    // A paused consumer must never hold up consensus.
    pub(super) fn offer(&self, data: Arc<[u8]>) -> bool {
        if self.dead.load(Acquire) {
            return false;
        }
        let n = data.len();
        if self.bytes.fetch_add(n, Relaxed) + n > QUEUE || self.out.try_send(data).is_err() {
            self.stop();
            return false;
        }
        true
    }
}

pub struct Listener {
    stop: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
    path: PathBuf,
    ino: u64,
}
impl Listener {
    pub fn bind(path: &Path, hub: Arc<Hub>, tx: Option<TxOut>) -> Result<Self> {
        if let Ok(info) = fs::symlink_metadata(path) {
            ensure!(
                info.file_type().is_socket(),
                "refusing to replace {}",
                path.display()
            );
            match UnixStream::connect(path) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path)?,
                _ => bail!("socket already in use: {}", path.display()),
            }
        }
        let socket = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        let ino = fs::symlink_metadata(path)?.ino();
        socket.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let task = thread::spawn(move || {
            let mut sessions = Vec::<(Arc<Client>, JoinHandle<()>)>::new();
            while !done.load(Acquire) {
                sessions.retain(|(_, t)| !t.is_finished());
                match socket.accept() {
                    Ok((mut input, _)) => {
                        if sessions.len() >= 128 {
                            continue;
                        }
                        let Ok(mut writer) = input.try_clone() else {
                            continue;
                        };
                        let Ok(ctrl) = input.try_clone() else {
                            continue;
                        };
                        if writer
                            .set_write_timeout(Some(Duration::from_secs(5)))
                            .is_err()
                        {
                            continue;
                        }
                        let (out, rx) = sync_channel::<Arc<[u8]>>(1024);
                        let client = Arc::new(Client {
                            socket: ctrl,
                            out,
                            bytes: AtomicUsize::new(0),
                            dead: AtomicBool::new(false),
                        });
                        hub.feed.lock().unwrap().connect(&client);
                        let c = client.clone();
                        let hub = hub.clone();
                        let tx = tx.clone();
                        let task = thread::spawn(move || {
                            thread::scope(|s| {
                                let c = &c;
                                s.spawn(move || {
                                    while !c.dead.load(Acquire) {
                                        match rx.recv_timeout(TICK) {
                                            Ok(data) => {
                                                if writer.write_all(&data).is_err() {
                                                    c.stop();
                                                    break;
                                                }
                                                c.bytes.fetch_sub(data.len(), Relaxed);
                                            }
                                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                                                continue
                                            }
                                            _ => break,
                                        }
                                    }
                                });
                                let (work, jobs) = sync_channel::<Vec<u8>>(8);
                                let jobs = Arc::new(Mutex::new(jobs));
                                for _ in 0..2 {
                                    let jobs = jobs.clone();
                                    let (hub, tx) = (&hub, &tx);
                                    s.spawn(move || {
                                        while !c.dead.load(Acquire) {
                                            let Ok(data) = jobs.lock().unwrap().recv() else {
                                                break;
                                            };
                                            if c.dead.load(Acquire) {
                                                break;
                                            }
                                            let id =
                                                u64::from_le_bytes(data[1..9].try_into().unwrap());
                                            let answer = match request(
                                                hub,
                                                tx.as_ref(),
                                                id,
                                                data[0],
                                                &data[9..],
                                            ) {
                                                Ok(f) => f,
                                                Err(e) => {
                                                    let mut f = Frame::new(ERROR, id);
                                                    f.blob(e.to_string().as_bytes());
                                                    f
                                                }
                                            };
                                            if !c.offer(answer.finish().into()) {
                                                break;
                                            }
                                        }
                                    });
                                }
                                drop(jobs);
                                let mut prefix = [0; 4];
                                while input.read_exact(&mut prefix).is_ok() {
                                    let n = u32::from_le_bytes(prefix) as usize;
                                    if !(9..=MAX_REQUEST).contains(&n) {
                                        break;
                                    }
                                    let mut buf = vec![0; n];
                                    if input.read_exact(&mut buf).is_err()
                                        || work.send(buf).is_err()
                                    {
                                        break;
                                    }
                                }
                                c.stop();
                            })
                        });
                        sessions.push((client, task));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                    Err(e) => {
                        eprintln!("socket accept: {e}");
                        thread::sleep(TICK);
                    }
                }
            }
            for (client, _) in &sessions {
                client.stop();
            }
            for (_, task) in sessions {
                let _ = task.join();
            }
        });
        Ok(Self {
            stop,
            task: Some(task),
            path: path.to_owned(),
            ino,
        })
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Release);
        let _ = self.task.take().unwrap().join();
        if fs::symlink_metadata(&self.path).is_ok_and(|s| s.ino() == self.ino) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn request(hub: &Hub, tx: Option<&TxOut>, id: u64, kind: u8, mut body: &[u8]) -> Result<Frame> {
    ensure!(id != 0, "reserved id");
    let mut f = Frame::new(RESULT, id);
    match kind {
        READ => {
            let state = &hub.state;
            let n = u64::from_le_bytes(take(&mut body)?);
            let Some(view) = state.views.get(n) else {
                return Ok(Frame::new(
                    if n > state.views.latest().height() {
                        NOT_READY
                    } else {
                        OUT_OF_RANGE
                    },
                    id,
                ));
            };
            let count = u32::from_le_bytes(take(&mut body)?) as usize;
            ensure!((1..=65536).contains(&count), "invalid read count");
            for _ in 0..count {
                match take::<1>(&mut body)?[0] {
                    ACCOUNT => match view.account(&take(&mut body)?)? {
                        Some(a) => {
                            f.byte(1);
                            f.account(&a);
                        }
                        None => f.byte(0),
                    },
                    SLOT => f.bytes(&view.storage(&take(&mut body)?, &take(&mut body)?)?),
                    CODE => match view.code(&take(&mut body)?)? {
                        Some(code) => {
                            f.byte(1);
                            f.blob(&code);
                        }
                        None => f.byte(0),
                    },
                    _ => bail!("unsupported read at this height"),
                }
                ensure!(f.0.len() <= MAX_RESPONSE, "batch response too large");
            }
        }
        TEMPLATE => {
            let outer = take(&mut body)?;
            let ms = u64::from_le_bytes(take(&mut body)?);
            ensure!(body.is_empty(), "trailing bytes");
            return super::template::request(hub, tx, id, outer, ms);
        }
        SEND => {
            let tx = tx.context("network is offline")?;
            let parent = take(&mut body)?;
            let proposer = take(&mut body)?;
            let slot = u64::from_le_bytes(take(&mut body)?);
            let count = u32::from_le_bytes(take(&mut body)?);
            ensure!((1..=4096).contains(&count), "invalid transaction count");
            let mut items = Vec::new();
            for _ in 0..count {
                let n = u32::from_le_bytes(take(&mut body)?) as usize;
                ensure!(n != 0 && n <= body.len(), "invalid transaction length");
                items.push(&body[..n]);
                body = &body[n..];
            }
            ensure!(body.is_empty(), "trailing bytes");
            match tx.submit_for(&items, parent, proposer, slot)? {
                Some(at) => f.num(at),
                None => return Ok(Frame::new(UNCERTAIN, id)),
            }
        }
        _ => bail!("unknown request"),
    }
    ensure!(body.is_empty(), "trailing bytes");
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::State;
    use store::{Account, AccountWrite, AcctChange, BlockWrites, Config, Store};

    fn receive(s: &mut UnixStream) -> Result<Vec<u8>> {
        let mut len = [0; 4];
        s.read_exact(&mut len)?;
        let mut frame = vec![0; u32::from_le_bytes(len) as usize];
        s.read_exact(&mut frame)?;
        Ok(frame)
    }

    #[test]
    fn join_during_execution_and_after_finalization() -> Result<()> {
        use alloy_primitives::B256;
        use buddy::{Acc, Blk, Event};
        use follower::{BlockInfo, Forecast, ForecastSlot, Observer};
        use node::layers::{follow_until, Events, Feed};
        use sae::net::Net;
        use std::collections::VecDeque;

        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("state");
        crate::snapshot::tests::fixture(&dir)?;
        fs::File::options()
            .write(true)
            .open(dir.join("firewood.heads"))?
            .set_len(128)?;
        let mut db = Store::open(Config::existing(&dir)?)?;
        let hub = Hub::new(State::new(db.finalized(), None)?, dir.clone());
        let rpc = crate::rpc::Rpc::new(hub.state.clone(), Net::Mainnet, dir.clone(), None);
        let path = dir.join("state.sock");
        let server = Listener::bind(&path, hub.clone(), None)?;
        fn connect(path: &Path) -> UnixStream {
            let s = UnixStream::connect(path).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s
        }
        fn template(s: &mut UnixStream, id: [u8; 32], ms: u64) -> Result<Vec<u8>> {
            let mut request = Frame::new(TEMPLATE, 42);
            request.bytes(&id);
            request.num(ms);
            s.write_all(&request.finish())?;
            let reply = receive(s)?;
            assert_eq!(&reply[1..9], &42u64.to_le_bytes());
            Ok(reply)
        }
        let mut early = connect(&path);
        // Synchronize with accept before feeding the anchor.
        early.write_all(&Frame::new(1, 1).finish())?;
        assert_eq!(receive(&mut early)?[0], ERROR);
        assert_eq!(template(&mut early, [0; 32], 345605000)?[0], NOT_READY);
        for n in [39, 41] {
            let mut bad = Frame::new(TEMPLATE, 43);
            bad.bytes(&vec![0; n]);
            early.write_all(&bad.finish())?;
            assert_eq!(receive(&mut early)?[0], ERROR);
        }
        struct Source<'a> {
            hub: &'a Hub,
            path: &'a Path,
            events: VecDeque<Event>,
            later: Option<(UnixStream, Vec<u8>, Vec<u8>)>,
            tip: BlockInfo,
        }
        impl Feed for Source<'_> {
            fn resume(&mut self, first: u64, _: bool) {
                assert_eq!(first, 0);
            }
            fn next(&mut self, _: Duration) -> Option<Event> {
                Some(self.events.pop_front().expect("missing event"))
            }
            fn verified(&mut self, hash: B256, result: Result<(), String>) {
                result.unwrap();
                if hash.0 == self.tip.hash {
                    self.hub.verified(self.tip, true);
                    self.hub.schedule(Forecast {
                        head: self.tip,
                        parent_time_s: 345600,
                        parent_p_height: 1,
                        parent_epoch: Some((1, 42, 345000)),
                        p_height: 3,
                        child_p_height: 2,
                        slots: vec![ForecastSlot {
                            height: 4,
                            time_ms: 345601000,
                            slot: 0,
                            proposer: [7; 20],
                        }],
                    });
                    let mut s = connect(self.path);
                    let head = receive(&mut s).unwrap();
                    assert_eq!(head[0], HEAD);
                    assert_eq!(
                        head.len(),
                        9 + 24
                            + 4
                            + u32::from_le_bytes(head[33..37].try_into().unwrap()) as usize
                            + 32
                    );
                    let block = receive(&mut s).unwrap();
                    let schedule = receive(&mut s).unwrap();
                    assert_eq!(block[0], EXECUTED);
                    assert_eq!(schedule[0], TURN);
                    assert_eq!(schedule.len(), 9 + 124 + 44);
                    assert_eq!(&schedule[41..73], &self.tip.id);
                    assert_eq!(&schedule[157..], &[7; 20]);
                    assert_eq!(&schedule[9..41], &hash.0);
                    assert_eq!(&schedule[89..97], &1u64.to_le_bytes());
                    assert_eq!(&schedule[97..105], &42u64.to_le_bytes());
                    assert_eq!(&schedule[105..113], &345000i64.to_le_bytes());
                    let reply = template(&mut s, self.tip.id, 345605000).unwrap();
                    assert_eq!((reply[0], reply.len()), (RESULT, 9 + 384));
                    assert_eq!(&reply[9..17], &3u64.to_le_bytes());
                    assert_eq!(&reply[17..49], &block[block.len() - 32..]);
                    assert_eq!(&reply[73..105], &store::EMPTY_ROOT);
                    assert_eq!(&reply[105..361], &[0; 256]);
                    assert_eq!(&reply[385..], &2u64.to_le_bytes());
                    self.later = Some((s, block, schedule));
                }
            }
        }
        let (_, seed, _) = crate::snapshot::context(&dir)?;
        let history = history::History::open(dir.join("archive"))?;
        let mut events = VecDeque::new();
        let mut tip = None;
        for n in 0..=3 {
            let raw = if n <= 1 {
                sae::header::encode_block(&seed[&n], &[], 0, &[])
            } else {
                history.block(n)?.unwrap().inner
            };
            let block = sae::header::decode_block(&raw)?;
            let backfill = n < 3;
            let info = BlockInfo {
                height: n,
                hash: block.hash.0,
                parent: block.header.parent_hash.0,
                id: [n as u8; 32],
                parent_id: [0; 32],
                time_ms: block.header.time * 1000,
                backfill,
            };
            hub.accepting(info);
            tip = Some(info);
            events.push_back(Event::Block(Arc::new(Blk {
                height: n,
                hash: block.hash,
                parent: block.header.parent_hash,
                raw,
                block,
                backfill,
                status: if backfill {
                    buddy::Status::Accepted
                } else {
                    buddy::Status::Seen
                },
                recv_ns: 0,
                send_ns: 0,
                rx_wall: 0,
                rx_mono: 0,
                parse_ns: 0,
                decode_ns: 0,
            })));
        }
        let tip = tip.unwrap();
        events.push_back(Event::Accepted(Acc {
            height: 3,
            hash: tip.hash.into(),
            recv_ns: 0,
            send_ns: 0,
            rx_wall: 0,
        }));
        let mut source = Source {
            hub: &hub,
            path: &path,
            events,
            later: None,
            tip,
        };
        assert!(follow_until(
            &mut db,
            Net::Mainnet,
            &mut source,
            &*hub,
            |_, t| Ok(t == 345600)
        )?);
        let (mut mid, live, schedule) = source.later.take().unwrap();
        assert_eq!(receive(&mut early)?[0], HEAD);
        let backfill = receive(&mut early)?;
        assert_eq!((backfill[0], backfill[9]), (EXECUTED, 1));
        assert_eq!(
            &backfill[backfill.len() - 32..],
            &history.block(2)?.unwrap().root
        );
        let backfill_final = receive(&mut early)?;
        assert_eq!(backfill_final[0], FINALIZED);
        assert_eq!(&backfill_final[9..41], &history.block(2)?.unwrap().hash);
        assert_eq!(&backfill_final[41..], &0u32.to_le_bytes());
        assert_eq!(receive(&mut early)?, live);
        assert_eq!(live[9], 0);
        let raw = history.block(3)?.unwrap().inner;
        assert_eq!(&live[38..38 + raw.len()], &raw);
        assert_eq!(&live[live.len() - 32..], &db.root());
        assert_eq!(receive(&mut early)?, schedule);
        let finality = receive(&mut early)?;
        assert_eq!(receive(&mut mid)?, finality);
        assert_eq!(finality[0], FINALIZED);
        assert_eq!(&finality[9..41], &tip.hash);
        assert_eq!(&finality[41..], &0u32.to_le_bytes());
        let reply = rpc
            .handle(serde_json::json!({
                "jsonrpc":"2.0", "id":1, "method":"eth_getBlockReceipts",
                "params":[alloy_primitives::hex::encode_prefixed(tip.hash)]
            }))
            .unwrap();
        assert_eq!(reply["result"], serde_json::json!([]), "{reply}");
        let mut late = connect(&path);
        let anchor = receive(&mut late)?;
        assert_eq!(anchor[0], HEAD);
        let n = u32::from_le_bytes(anchor[33..37].try_into().unwrap()) as usize;
        assert_eq!(
            sae::header::CHeader::decode(&anchor[37..37 + n])?.hash().0,
            tip.hash
        );
        assert_eq!(receive(&mut late)?, schedule);
        let min = tip.time_ms
            + scheduler::min_delay_ms(
                sae::header::decode_block(&raw)?
                    .header
                    .min_delay_excess
                    .unwrap(),
            );
        assert_eq!(template(&mut late, tip.id, min - 1)?[0], ERROR);
        let now = template(&mut late, tip.id, min)?;
        assert_eq!(&now[9..17], &2u64.to_le_bytes());
        let selected = hub.feed.lock().unwrap().branch(tip.id)?.unwrap().0;
        let mut updated = Forecast {
            head: tip,
            parent_time_s: 345600,
            parent_p_height: 1,
            parent_epoch: Some((1, 42, 345000)),
            p_height: 3,
            child_p_height: 2,
            slots: vec![],
        };
        hub.schedule(updated.clone());
        let no_slots = receive(&mut late)?;
        assert_eq!((no_slots[0], no_slots.len()), (TURN, 9 + 124));
        assert!(hub.feed.lock().unwrap().still_preferred(&selected));
        updated.head.id = [99; 32];
        hub.schedule(updated.clone());
        let switched = receive(&mut late)?;
        assert_eq!(&switched[9..41], &tip.hash);
        assert_eq!(&switched[41..73], &updated.head.id);
        assert_eq!(template(&mut late, tip.id, 345605000)?[0], ERROR);
        updated.head.id = tip.id;
        hub.schedule(updated.clone());
        assert_eq!(receive(&mut late)?, no_slots);
        assert!(!hub.feed.lock().unwrap().still_preferred(&selected));
        hub.unavailable();
        assert_eq!(receive(&mut late)?, [TURN, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(template(&mut late, tip.id, 345605000)?[0], NOT_READY);
        hub.schedule(updated);
        assert_eq!(receive(&mut late)?, no_slots);
        hub.reset();
        assert!(receive(&mut late).is_err());
        drop(server);
        drop(rpc);
        drop(hub);
        db.close().map_err(Into::into)
    }

    #[test]
    fn pending_code_and_state_are_visible_during_commit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let db = firewood::open(
            dir.join("firewood"),
            firewood_storage::NodeHashAlgorithm::Ethereum,
            firewood::db::DbConfig::builder().build(),
        )?;
        db.close()?;
        fs::write(dir.join("checkpoint.json"),serde_json::json!({
            "network_id":1,"height":1,"hash":store::hex(&[1;32]),"root":store::hex(&store::EMPTY_ROOT),"code_bytes":0
        }).to_string())?;
        fs::write(dir.join("code.bin"), [])?;
        let mut db = Store::open(Config::existing(dir)?)?;
        let hub = Hub::new(State::new(db.finalized(), None)?, dir.to_owned());
        let path = dir.join("state.sock");
        let server = Listener::bind(&path, hub.clone(), None)?;
        let mut readers = [UnixStream::connect(&path)?, UnixStream::connect(&path)?];
        let code = vec![0x60, 0x00, 0x00];
        let hash = store::keccak::keccak256(&code);
        let account = Account {
            code_hash: hash,
            nonce: 1,
            ..Default::default()
        };
        let mut change = AccountWrite::by_addr(&[7; 20], AcctChange::Set(account));
        change.set_slot(&[8; 32], [9; 32]);
        let writes = BlockWrites {
            height: 2,
            block_hash: [2; 32],
            accounts: vec![change],
            codes: vec![(hash, code.clone())],
        };
        let mut req = Frame::new(READ, 1);
        req.num(2);
        req.count(3);
        req.byte(ACCOUNT);
        req.bytes(&[7; 20]);
        req.byte(SLOT);
        req.bytes(&[7; 20]);
        req.bytes(&[8; 32]);
        req.byte(CODE);
        req.bytes(&hash);
        let req = req.finish();
        for stream in &mut readers {
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.write_all(&req)?;
            assert_eq!(receive(stream)?[0], NOT_READY);
        }
        let mut want = Frame::new(RESULT, 1);
        want.byte(1);
        want.account(&account);
        want.bytes(&[9; 32]);
        want.byte(1);
        want.blob(&code);
        let want = want.finish();
        db.publish_final(&writes, None, [0; 5], |_| {
            hub.feed.lock().unwrap().push(Frame::new(FINALIZED, 0));
            for stream in &mut readers {
                assert_eq!(receive(stream).unwrap()[0], FINALIZED);
                stream.write_all(&req)?;
                assert_eq!(receive(stream).unwrap(), &want[4..]);
            }
            Ok(())
        })?;
        let rpc = crate::rpc::Rpc::new(hub.state.clone(), sae::net::Net::Mainnet, dir.into(), None);
        let http = crate::rpc::Listener::bind("127.0.0.1:0".parse()?, rpc)?;
        let url = format!("http://{}/inventory/2", http.local_addr());
        let mut got = Vec::new();
        ureq::get(&url)
            .call()?
            .into_reader()
            .read_to_end(&mut got)?;
        let mut expect = vec![2; 32];
        expect.push(CODE);
        expect.extend_from_slice(&hash);
        expect.push(SLOT);
        expect.extend_from_slice(&store::keccak::keccak256(&[7; 20]));
        expect.extend_from_slice(&store::keccak::keccak256(&[8; 32]));
        expect.extend_from_slice(&[9; 32]);
        assert_eq!(got, expect);
        drop(http);
        drop(server);
        assert!(!path.exists());
        drop(hub);
        db.close()?;
        Ok(())
    }
}
