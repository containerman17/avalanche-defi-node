use super::{Hub, State};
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
    fn stop(&self) {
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
    fn send_rows(&self, f: Frame) -> store::Result<()> {
        while self.bytes.load(Relaxed) > QUEUE / 4 && !self.dead.load(Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        if !self.offer(f.finish().into()) {
            return Err(store::Error::Invalid("scan disconnected".into()));
        }
        Ok(())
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
                        hub.clients.lock().unwrap().push(Arc::downgrade(&client));
                        let c = client.clone();
                        let state = hub.state.clone();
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
                                    let (state, tx) = (&state, &tx);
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
                                                c,
                                                state,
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

fn request(
    client: &Client,
    state: &State,
    tx: Option<&TxOut>,
    id: u64,
    kind: u8,
    mut body: &[u8],
) -> Result<Frame> {
    ensure!(id != 0, "reserved id");
    let mut f = Frame::new(RESULT, id);
    match kind {
        STATUS => {
            let v = state.views.latest();
            f.num(v.height());
            f.num(state.first());
            f.num(state.views.oldest());
            f.bytes(&v.block_hash());
            f.bytes(&v.root());
            f.byte(state.archive.is_some() as u8);
        }
        READ | SCAN => {
            let n = u64::from_le_bytes(take(&mut body)?);
            let Some(p) = state.pin(n) else {
                return Ok(Frame::new(
                    if n > state.views.latest().height() {
                        NOT_READY
                    } else {
                        OUT_OF_RANGE
                    },
                    id,
                ));
            };
            f.num(p.height);
            if kind == SCAN {
                if p.history.is_some() {
                    return Ok(Frame::new(OUT_OF_RANGE, id));
                }
                let tag = take::<1>(&mut body)?[0];
                ensure!(body.len() <= 32, "prefix too long");
                let mut part = Frame::new(ROWS, id);
                part.num(p.height);
                let mut emit = |write: &dyn Fn(&mut Frame)| -> store::Result<()> {
                    write(&mut part);
                    if part.0.len() >= CHUNK {
                        let mut next = Frame::new(ROWS, id);
                        next.num(p.height);
                        client.send_rows(std::mem::replace(&mut part, next))?;
                    }
                    Ok(())
                };
                match tag {
                    ACCOUNT => p.view.for_each_account(body, |k, a| {
                        emit(&|r| {
                            r.bytes(k);
                            r.account(a)
                        })
                    })?,
                    SLOT => p.view.for_each_slot(body, |a, k, v| {
                        emit(&|r| {
                            r.bytes(a);
                            r.bytes(k);
                            r.bytes(v)
                        })
                    })?,
                    CODE if body.is_empty() => p.view.for_each_code_hash(|hash| {
                        let code = p
                            .view
                            .code(hash)?
                            .ok_or_else(|| store::Error::Corrupt("missing runtime code".into()))?;
                        emit(&|r| {
                            r.bytes(hash);
                            r.blob(&code)
                        })
                    })?,
                    _ => bail!("invalid scan"),
                }
                if part.0.len() > 21 {
                    client.send_rows(part)?;
                }
                return Ok(f);
            }
            let count = u32::from_le_bytes(take(&mut body)?) as usize;
            ensure!(count <= 65536, "too many reads");
            f.count(count);
            for _ in 0..count {
                match take::<1>(&mut body)?[0] {
                    ACCOUNT => match p.account(&take(&mut body)?)? {
                        Some(a) => {
                            f.byte(1);
                            f.account(&a);
                        }
                        None => f.byte(0),
                    },
                    SLOT => f.bytes(&p.slot(&take(&mut body)?, &take(&mut body)?)?),
                    CODE => match p.view.code(&take(&mut body)?)? {
                        Some(code) => {
                            f.byte(1);
                            f.blob(&code);
                        }
                        None => f.byte(0),
                    },
                    STORAGE_ROOT if p.history.is_none() => {
                        let addr = take::<20>(&mut body)?;
                        f.bytes(
                            &p.view
                                .storage_root_hashed(&store::keccak::keccak256(&addr))?,
                        );
                    }
                    _ => bail!("unsupported read at this height"),
                }
                ensure!(f.0.len() <= MAX_RESPONSE, "batch response too large");
            }
        }
        SEND => {
            let tx = tx.context("network is offline")?;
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
            let sent = tx.submit(&items)?;
            f.num(sent.tip);
            f.bytes(&sent.hash);
            f.count(sent.writes.len());
            for (node, at) in sent.writes {
                f.bytes(&node.0);
                f.num(at);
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
    use store::{Account, AccountWrite, AcctChange, BlockWrites, Config, Store};

    fn receive(s: &mut UnixStream) -> Result<Vec<u8>> {
        let mut len = [0; 4];
        s.read_exact(&mut len)?;
        let mut frame = vec![0; u32::from_le_bytes(len) as usize];
        s.read_exact(&mut frame)?;
        Ok(frame)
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
        want.num(2);
        want.count(3);
        want.byte(1);
        want.account(&account);
        want.bytes(&[9; 32]);
        want.byte(1);
        want.blob(&code);
        let want = want.finish();
        db.publish_final(&writes, None, [0; 5], |_| {
            hub.push(Frame::new(FINALIZED, 0));
            for stream in &mut readers {
                assert_eq!(receive(stream).unwrap()[0], FINALIZED);
                stream.write_all(&req)?;
                assert_eq!(receive(stream).unwrap(), &want[4..]);
            }
            Ok(())
        })?;
        drop(server);
        assert!(!path.exists());
        drop(hub);
        db.close()?;
        Ok(())
    }
}
