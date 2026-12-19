//! Chain time decides what to export. The consumer only sees complete directories.
use super::*;
use std::{io, path::PathBuf, sync::atomic::Ordering::Relaxed};

const PERIOD: u64 = 3 * 86_400;
const CURSOR: &str = ".staged.json";

#[derive(Default, Serialize, Deserialize)]
struct Cursor {
    history_tip: u64,
    state_cut: u64,
}

pub struct Outbound {
    dir: PathBuf,
    db: PathBuf,
    firewood: Option<PathBuf>,
    lock: File,
    cursor: Cursor,
    next: Option<u64>,
}

impl Outbound {
    pub fn open(db: &Path, dir: &Path) -> Result<Self> {
        Self::open_with_firewood(db, dir, None)
    }

    pub fn open_with_firewood(db: &Path, dir: &Path, firewood: Option<&Path>) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let db = db.canonicalize()?;
        let dir = dir.canonicalize()?;
        ensure!(
            !db.starts_with(&dir) && !dir.starts_with(&db),
            "use separate DB and outbound directories"
        );
        if let Some(path) = firewood {
            let ext = path.canonicalize()?;
            ensure!(
                !ext.starts_with(&dir) && !dir.starts_with(&ext),
                "use separate Firewood and outbound directories"
            );
        }
        let lock = File::open(&dir)?;
        lock.try_lock()
            .context("another outbound writer is running")?;
        let cursor = match File::open(dir.join(CURSOR)) {
            Ok(f) => serde_json::from_reader(f)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Cursor::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            dir,
            db,
            firewood: firewood.map(Path::to_owned),
            lock,
            cursor,
            next: None,
        })
    }

    fn record(&self) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(&self.dir)?;
        serde_json::to_writer(&mut file, &self.cursor)?;
        file.as_file().sync_all()?;
        file.persist(self.dir.join(CURSOR))?;
        self.lock.sync_all()?;
        Ok(())
    }

    /// A crash can occur after finalization but before an export finishes.
    pub fn resume(&mut self, history: &History) -> Result<bool> {
        let ranges = history.ranges();
        let Some(tip) = ranges.last() else {
            return Ok(false);
        };
        let seed = context(&self.db)?;
        let origin = seed.1[&seed.0].time;
        self.next = Some(
            self.cursor
                .state_cut
                .max(origin)
                .checked_add(PERIOD)
                .context("invalid state cutoff")?,
        );
        for range in &ranges[..ranges.len() - 1] {
            if range.last <= self.cursor.history_tip {
                continue;
            }
            ensure!(
                self.cursor.history_tip == 0 || self.cursor.history_tip + 1 == range.first,
                "outbound history gap"
            );
            let path = self
                .dir
                .join(format!("history-{}-{}", range.first, range.last));
            if !path.try_exists()? {
                eprintln!("outbound sealing history {}..{}", range.first, range.last);
                staged(&path, |dir| pack_week(history, &seed, range, dir))?;
            } else {
                let week: Week = serde_json::from_reader(File::open(path.join("week.json"))?)?;
                ensure!(
                    week.first == range.first && week.last == range.last,
                    "wrong staged week"
                );
            }
            self.cursor.history_tip = range.last;
            self.record()?;
            eprintln!("outbound history ready {}..{}", range.first, range.last);
        }
        Ok(tip.last_timestamp >= self.next.unwrap())
    }

    pub fn finalized(&mut self, history: &History, parent: u64, now: u64) -> Result<bool> {
        if self.next.is_none() || history::calendar_week(parent) != history::calendar_week(now) {
            return self.resume(history);
        }
        Ok(now >= self.next.unwrap())
    }

    /// The follower and all readers have been closed. Never copy an active file.
    pub fn checkpoint(&mut self) -> Result<()> {
        let (state, _lock) = locked_checkpoint(&self.db, self.firewood.as_deref())?;
        let history = History::open(self.db.join("archive"))?;
        check_head(&history, &state)?;
        let now = history.ranges().last().unwrap().last_timestamp;
        drop(history);
        let cut = self.next.context("missing snapshot cutoff")?;
        ensure!(now >= cut, "premature Firewood checkpoint");
        let path = self.dir.join(format!("firewood-{}", state.height));
        if !path.try_exists()? {
            // Bound disk usage if the uploader is unavailable for several intervals.
            while fs::read_dir(&self.dir)?.any(|e| {
                e.is_ok_and(|e| e.file_name().as_encoded_bytes().starts_with(b"firewood-"))
            }) {
                if node::layers::STOP.load(Relaxed) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_secs(5));
            }
            eprintln!(
                "outbound staging Firewood {} at chain time {now}, cutoff {cut}",
                state.height
            );
            staged(&path, |dir| {
                let files = state_files(state.p_height)
                    .into_iter()
                    .map(|name| copy_asset(&self.db, self.firewood.as_deref(), dir, name))
                    .collect::<Result<_>>()?;
                let m = Manifest {
                    version: 1,
                    state: state.clone(),
                    files,
                    weeks: vec![],
                };
                m.validate()?;
                serde_json::to_writer_pretty(File::create_new(dir.join(MANIFEST))?, &m)?;
                Ok(())
            })?;
        } else {
            let m: Manifest = serde_json::from_reader(File::open(path.join(MANIFEST))?)?;
            m.validate()?;
            ensure!(
                m.state == state && m.weeks.is_empty(),
                "wrong staged checkpoint"
            );
        }
        self.cursor.state_cut = cut + (now - cut) / PERIOD * PERIOD;
        self.record()?;
        eprintln!("outbound Firewood ready {}", state.height);
        Ok(())
    }
}

fn copy_asset(src: &Path, firewood: Option<&Path>, dest: &Path, path: String) -> Result<Asset> {
    let mut input = File::open(state_path(src, firewood, &path)?)?;
    let out = dest.join(&path);
    fs::create_dir_all(out.parent().unwrap())?;
    let mut file = File::create_new(out)?;
    let mut digest = Sha256::new();
    let mut buf = vec![0; 1024 * 1024];
    let mut bytes = 0;
    loop {
        ensure!(
            !node::layers::STOP.load(Relaxed),
            "checkpoint copy interrupted"
        );
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])?;
        digest.update(&buf[..n]);
        bytes += n as u64;
    }
    Ok(Asset {
        path,
        bytes,
        sha256: format!("{:x}", digest.finalize()),
    })
}

fn pack_week(history: &History, seed: &Seed, range: &WeekRange, dir: &Path) -> Result<()> {
    let WeekRange {
        first,
        last,
        first_timestamp,
        last_timestamp,
        ..
    } = *range;
    let temp = tempfile::tempdir_in(dir)?;
    let src = temp.path();
    fs::create_dir(src.join("archive"))?;
    fs::create_dir(src.join("contexts"))?;
    history.compact_week(first, &src.join(week_path(first)))?;
    let replay = predecessor(history, seed, first)?;
    serde_json::to_writer(File::create_new(src.join(context_path(first)))?, &replay)?;
    let predecessor = describe(src, context_path(first))?;
    let files = database_files(src, first)?
        .into_iter()
        .map(|p| describe(src, p))
        .collect::<Result<Vec<_>>>()?;
    fs::create_dir(dir.join("history"))?;
    let path = packed_path(first, last);
    let mut packed = File::create_new(dir.join(&path))?;
    for asset in std::iter::once(&predecessor).chain(&files) {
        let n = io::copy(&mut File::open(src.join(&asset.path))?, &mut packed)?;
        ensure!(n == asset.bytes, "short history file");
    }
    drop(packed);
    temp.close()?;
    let week = Week {
        first,
        last,
        first_timestamp,
        last_timestamp,
        predecessor,
        files,
        packed: Some(describe(dir, path)?),
    };
    serde_json::to_writer_pretty(File::create_new(dir.join("week.json"))?, &week)?;
    Ok(())
}
