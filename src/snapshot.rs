//! Independent checkpoints and continuous history. A release becomes visible
//! only after every selected object and the checkpoint's archive anchor verify.
mod outbound;
pub use outbound::Outbound;

use anyhow::{ensure, Context, Result};
use history::{History, WeekRange};
use sae::{
    gastime::{settled_gas_time, GasTime},
    header::{decode_head, CHeader},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

pub const MAINNET_CATALOG: &str =
    "https://pub-afa167e956d842b1906fe3338b43f643.r2.dev/mainnet/firewood9000/v2/catalog.json";

const FIREWOOD: &str = "firewood/firewood.db";
const STATE: &[&str] = &[
    "checkpoint.json",
    FIREWOOD,
    "firewood.heads",
    "code.bin",
    "code.delta",
];
const TIP: &str = "follower/p-tip.txt";
const CONTEXT: &str = "replay.json";
const MANIFEST: &str = "manifest.json";

#[derive(Serialize, Deserialize)]
struct Replay {
    height: u64,
    clock: [u64; 5],
    headers: Vec<String>,
}

type Seed = (u64, BTreeMap<u64, CHeader>, GasTime);

impl Replay {
    fn seed(&self) -> Result<Seed> {
        let first = self.height.saturating_sub(256);
        ensure!(
            self.headers.len() as u64 == self.height - first + 1,
            "incomplete BLOCKHASH window"
        );
        let mut headers = BTreeMap::new();
        let mut previous = None;
        for (n, encoded) in (first..=self.height).zip(&self.headers) {
            let bytes = alloy_primitives::hex::decode(encoded)?;
            let h = CHeader::decode(&bytes)?;
            ensure!(
                h.number == n && h.encode() == bytes,
                "bad replay header at {n}"
            );
            if let Some(hash) = previous {
                ensure!(h.parent_hash == hash, "broken replay header link at {n}");
            }
            previous = Some(h.hash());
            headers.insert(n, h);
        }
        let [s, f, excess, target, price] = self.clock;
        let header = &headers[&self.height];
        ensure!(
            header.target_exponent.unwrap_or(0) == target
                && header.min_price_exponent.unwrap_or(0) == price,
            "wrong replay gas configuration"
        );
        Ok((
            self.height,
            headers,
            settled_gas_time(target, price, s, f, excess)?,
        ))
    }
}

fn replay(height: u64, headers: &BTreeMap<u64, CHeader>, clock: [u64; 5]) -> Replay {
    Replay {
        height,
        clock,
        headers: headers
            .range(height.saturating_sub(256)..=height)
            .map(|(_, h)| alloy_primitives::hex::encode(h.encode()))
            .collect(),
    }
}

pub fn save_context(
    dir: &Path,
    height: u64,
    headers: &BTreeMap<u64, CHeader>,
    clock: GasTime,
) -> Result<()> {
    let fields = node::layers::clock_fields(
        headers.get(&height).context("missing replay parent")?,
        clock,
    );
    let r = replay(height, headers, fields);
    ensure!(r.seed()?.2 == clock, "inconsistent replay clock");
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut temp, &r)?;
    temp.as_file().sync_all()?;
    temp.persist(dir.join(CONTEXT))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn context(dir: &Path) -> Result<Seed> {
    serde_json::from_reader::<_, Replay>(File::open(dir.join(CONTEXT))?)?.seed()
}

fn predecessor(history: &History, seed: &Seed, first: u64) -> Result<Replay> {
    let height = first.checked_sub(1).context("genesis is unsupported")?;
    ensure!(height >= seed.0, "missing archive predecessor");
    let mut headers = BTreeMap::new();
    let mut clock = node::layers::clock_fields(&seed.1[&seed.0], seed.2);
    for n in height.saturating_sub(256)..=height {
        let h = if n <= seed.0 {
            seed.1.get(&n).context("missing seed header")?.clone()
        } else {
            let b = history.block(n)?.context("missing historical header")?;
            let (header, hash) = decode_head(&b.inner)?;
            ensure!(hash.0 == b.hash, "historical header hash mismatch at {n}");
            clock = b.clock;
            header
        };
        headers.insert(n, h);
    }
    let r = replay(height, &headers, clock);
    check_parent(history, &r.seed()?, first)?;
    Ok(r)
}

fn check_parent(history: &History, seed: &Seed, first: u64) -> Result<()> {
    let b = history.block(first)?.context("missing first block")?;
    let parent = &seed.1[&seed.0];
    ensure!(
        seed.0.checked_add(1) == Some(first)
            && parent.hash().0 == b.parent_hash
            && parent.time == b.parent_time,
        "wrong archive predecessor for {first}"
    );
    let (header, hash) = decode_head(&b.inner)?;
    ensure!(
        hash.0 == b.hash && header.number == first && header.parent_hash == parent.hash(),
        "bad first block at {first}"
    );
    let step = sae::clock::step(&seed.2, &header, b.gas_consumed)?;
    ensure!(
        step.base_fee == b.base_fee && node::layers::clock_fields(&header, step.after) == b.clock,
        "bad replay clock at {first}"
    );
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Week {
    first: u64,
    last: u64,
    first_timestamp: u64,
    last_timestamp: u64,
    predecessor: Asset,
    files: Vec<Asset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    packed: Option<Asset>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    network: u64,
    height: u64,
    hash: String,
    root: String,
    p_height: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    state: Checkpoint,
    files: Vec<Asset>,
    weeks: Vec<Week>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    version: u32,
    snapshots: Vec<Manifest>,
    weeks: Vec<Week>,
}

impl Catalog {
    fn release(self, archive: bool) -> Result<Manifest> {
        ensure!(self.version == 2, "unsupported catalog");
        let mut previous = 0;
        for snapshot in &self.snapshots {
            ensure!(
                snapshot.version == 1
                    && snapshot.weeks.is_empty()
                    && snapshot.state.network == 1
                    && snapshot.state.height > previous,
                "invalid checkpoint sequence"
            );
            snapshot.validate()?;
            previous = snapshot.state.height;
        }
        let limit = if archive {
            self.weeks
                .last()
                .context("no sealed history in catalog")?
                .last
        } else {
            u64::MAX
        };
        let mut chosen = self
            .snapshots
            .into_iter()
            .rev()
            .find(|m| m.state.height <= limit)
            .context("no checkpoint covered by published history")?;
        chosen.version = 2;
        if archive {
            chosen.weeks = self.weeks;
        }
        chosen.validate()?;
        Ok(chosen)
    }
}

fn p_file(height: u64) -> String {
    format!("follower/pchain/snapshot-{height}.txt")
}

fn p_height(dir: &Path, network: u64) -> Result<Option<u64>> {
    let path = dir.join(TIP);
    if !path.try_exists()? {
        return Ok(None);
    }
    let h = fs::read_to_string(path)?
        .split_whitespace()
        .next()
        .context("empty P tip")?
        .parse()?;
    let tip = follower::pengine::read_p_tip(&dir.join("follower"), h).context("invalid P tip")?;
    let bytes = fs::read(dir.join(p_file(h))).context("missing P snapshot at tip")?;
    let pc = pchain::PChain::from_snapshot(&dir.join("follower/pchain"), &bytes)?;
    let name = match network {
        1 => "mainnet",
        5 => "fuji",
        _ => anyhow::bail!("unsupported network"),
    };
    ensure!(
        pc.network().name == name && pc.height() == h && pc.last_id() == tip.inner_id,
        "P snapshot and tip mismatch"
    );
    Ok(Some(h))
}

fn state_files(p: Option<u64>) -> Vec<String> {
    let mut files: Vec<_> = STATE.iter().map(|s| s.to_string()).collect();
    if let Some(h) = p {
        files.extend([TIP.to_owned(), p_file(h)]);
    }
    files
}

fn checkpoint(dir: &Path) -> Result<Checkpoint> {
    locked_checkpoint(dir, None).map(|(state, _)| state)
}

fn locked_checkpoint(dir: &Path, firewood: Option<&Path>) -> Result<(Checkpoint, Arc<File>)> {
    let config = store::Config::existing(dir)?.with_firewood_dir(firewood)?;
    let network = config.network_id;
    let p_height = p_height(dir, network)?;
    let store = store::Store::open(config)?;
    let state = Checkpoint {
        network,
        height: store.height(),
        hash: store::hex(&store.block_hash()),
        root: store::hex(&store.root()),
        p_height,
    };
    Ok((state, store.close_locked()?))
}

fn check_head(history: &History, state: &Checkpoint) -> Result<()> {
    let (n, hash) = history.head().context("empty history")?;
    let b = history.block(n)?.context("missing last block")?;
    ensure!(
        n == state.height && store::hex(&hash) == state.hash && store::hex(&b.root) == state.root,
        "archive and Firewood must be at the same finalized block before release"
    );
    Ok(())
}

fn packed_path(first: u64, last: u64) -> String {
    format!("history/{first}-{last}.bin")
}

fn week_path(first: u64) -> String {
    format!("archive/week-{first:020}")
}

fn context_path(first: u64) -> String {
    format!("contexts/{first:020}.json")
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|x| x.is_ascii_digit())
}

// Only native Fjall 3 database files are release inputs. Lock files are empty.
fn database_file(name: &str) -> bool {
    match name.split('/').collect::<Vec<_>>().as_slice() {
        ["version" | "lock"] => true,
        [journal] => journal.strip_suffix(".jnl").is_some_and(digits),
        ["keyspaces", id, v] => {
            digits(id) && (*v == "current" || v.strip_prefix('v').is_some_and(digits))
        }
        ["keyspaces", id, "tables" | "blobs", n] => digits(id) && digits(n),
        _ => false,
    }
}

fn database_files(dir: &Path, first: u64) -> Result<Vec<String>> {
    let base = week_path(first);
    let mut pending = vec![String::new()];
    let mut files = Vec::new();
    while let Some(sub) = pending.pop() {
        for item in fs::read_dir(dir.join(&base).join(&sub))? {
            let entry = item?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF8 week entry"))?;
            let rel = format!("{sub}{name}");
            let ty = entry.file_type()?;
            if ty.is_dir() {
                ensure!(
                    rel == "keyspaces"
                        || (rel.starts_with("keyspaces/") && rel.split('/').count() <= 3),
                    "unexpected week directory {rel}"
                );
                pending.push(format!("{rel}/"));
            } else {
                ensure!(
                    ty.is_file() && database_file(&rel),
                    "unexpected week file {rel}"
                );
                if rel == "lock" {
                    ensure!(entry.metadata()?.len() == 0, "nonempty week lock");
                }
                files.push(format!("{base}/{rel}"));
            }
        }
    }
    files.sort_unstable();
    Ok(files)
}

fn check_source(dir: &Path, name: &str) -> Result<()> {
    let mut path = dir.to_owned();
    for part in name.split('/') {
        path.push(part);
        ensure!(
            !fs::symlink_metadata(&path)?.is_symlink(),
            "symlink in release source {name}"
        );
    }
    ensure!(path.is_file(), "invalid source {name}");
    Ok(())
}

fn duplicate(dir: &Path, out: &Path, name: &str) -> Result<()> {
    check_source(dir, name)?;
    let path = out.join(name);
    fs::create_dir_all(path.parent().unwrap())?;
    fs::copy(dir.join(name), &path)?;
    Ok(())
}

// Archive names stay portable even when the live trie is on its own filesystem.
fn state_path(dir: &Path, firewood: Option<&Path>, name: &str) -> Result<PathBuf> {
    let (base, local) = match (firewood, name) {
        (Some(path), FIREWOOD) => (path, "firewood.db"),
        _ => (dir, name),
    };
    ensure!(!base.is_symlink(), "symlink in state directory");
    check_source(base, local)?;
    Ok(base.join(local))
}

fn describe(dir: &Path, path: String) -> Result<Asset> {
    describe_file(&dir.join(&path), path)
}

fn describe_file(src: &Path, path: String) -> Result<Asset> {
    let mut file = File::open(src)?;
    let mut digest = Sha256::new();
    let bytes = std::io::copy(&mut file, &mut digest)?;
    Ok(Asset {
        path,
        bytes,
        sha256: format!("{:x}", digest.finalize()),
    })
}

fn sync_tree(dir: &Path) -> Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        if e.file_type()?.is_dir() {
            sync_tree(&e.path())?;
        } else {
            File::open(e.path())?.sync_all()?;
        }
    }
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn staged(out: &Path, populate: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    stage_into(out, false, populate)
}

fn stage_into(
    out: &Path,
    allow_empty: bool,
    populate: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    ensure!(
        !out.is_symlink()
            && (!out.try_exists()?
                || (allow_empty && out.is_dir() && fs::read_dir(out)?.next().is_none())),
        "destination {} already exists",
        out.display()
    );
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let stage = tempfile::Builder::new()
        .prefix(".snapshot-")
        .tempdir_in(parent)?;
    populate(stage.path())?;
    sync_tree(stage.path())?;
    fs::rename(stage.path(), out)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn check_archive(db: &Path, copy_to: Option<&Path>) -> Result<()> {
    let path = db.join("archive");
    ensure!(!path.is_symlink(), "symlinked archive");
    let lock = File::open(&path)?;
    lock.try_lock().context("archive still running")?;
    for item in fs::read_dir(path)? {
        let e = item?;
        let name = e
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("bad week path"))?;
        if name == ".opening" {
            continue;
        }
        let first: u64 = name
            .strip_prefix("week-")
            .context("unexpected archive file")?
            .parse()?;
        ensure!(
            e.file_type()?.is_dir() && format!("archive/{name}") == week_path(first),
            "bad archive path"
        );
        for file in database_files(db, first)? {
            if let Some(dir) = copy_to {
                duplicate(db, dir, &file)?;
            }
        }
    }
    Ok(())
}

fn make_weeks(db: &Path, source: &Path, dir: &Path, state: &Checkpoint) -> Result<Vec<Week>> {
    if !db.join("archive").try_exists()? {
        return Ok(vec![]);
    }
    check_archive(db, (source != db).then_some(source))?;
    if !source.join("archive").try_exists()? {
        return Ok(vec![]);
    }
    let history = History::open(source.join("archive"))?;
    if history.first().is_none() {
        return Ok(vec![]);
    }
    check_source(db, CONTEXT)?;
    let seed = context(db)?;
    check_head(&history, state)?;
    let ranges = history.ranges();
    fs::create_dir(dir.join("contexts"))?;
    for range in &ranges {
        let replay = predecessor(&history, &seed, range.first)?;
        serde_json::to_writer(
            File::create_new(dir.join(context_path(range.first)))?,
            &replay,
        )?;
    }
    drop(history);
    let mut weeks = Vec::new();
    for WeekRange {
        first,
        last,
        first_timestamp,
        last_timestamp,
        ..
    } in ranges
    {
        let files = database_files(source, first)?
            .into_iter()
            .map(|p| describe(source, p))
            .collect::<Result<_>>()?;
        weeks.push(Week {
            first,
            last,
            first_timestamp,
            last_timestamp,
            predecessor: describe(dir, context_path(first))?,
            files,
            packed: None,
        });
    }
    Ok(weeks)
}

/// Produce a self-contained release in a new directory, with no node identity.
pub fn create(db: &Path, out: &Path) -> Result<()> {
    export(db, out, true, None)
}

/// Generate only a manifest and the predecessor contexts. Keep the node stopped
/// until the files named by the manifest have been uploaded and verified.
pub fn index(db: &Path, out: &Path) -> Result<()> {
    export(db, out, false, None)
}

pub fn export(db: &Path, out: &Path, copy: bool, firewood: Option<&Path>) -> Result<()> {
    ensure!(
        !db.is_symlink() && !db.join("HALT").try_exists()?,
        "invalid or halted database"
    );
    let network = store::Config::existing(db)?
        .with_firewood_dir(firewood)?
        .network_id;
    let p = p_height(db, network)?;
    staged(out, |dir| {
        let paths = state_files(p);
        let (source, state, _lock) = if copy {
            let lock = Arc::new(File::open(db)?);
            lock.try_lock()
                .context("stop the node before taking a snapshot")?;
            for name in &paths {
                let src = state_path(db, firewood, name)?;
                let dest = dir.join(name);
                fs::create_dir_all(dest.parent().unwrap())?;
                fs::copy(src, dest)?;
            }
            (dir, checkpoint(dir)?, lock)
        } else {
            let (state, lock) = locked_checkpoint(db, firewood)?;
            (db, state, lock)
        };
        ensure!(p == state.p_height, "P checkpoint changed during export");
        let weeks = make_weeks(db, source, dir, &state)?;
        let split = if copy { None } else { firewood };
        let files = paths
            .into_iter()
            .map(|p| describe_file(&state_path(source, split, &p)?, p))
            .collect::<Result<_>>()?;
        let manifest = Manifest {
            version: 1,
            state,
            files,
            weeks,
        };
        manifest.validate()?;
        serde_json::to_writer_pretty(File::create_new(dir.join(MANIFEST))?, &manifest)?;
        Ok(())
    })
}

impl Manifest {
    fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.version, 1 | 2) && matches!(self.state.network, 1 | 5),
            "unsupported release"
        );
        let mut allowed: BTreeSet<_> = state_files(self.state.p_height).into_iter().collect();
        for f in &self.files {
            ensure!(
                allowed.remove(&f.path),
                "unexpected or repeated state file {}",
                f.path
            );
        }
        ensure!(allowed.is_empty(), "missing state files");

        let mut prev: Option<&Week> = None;
        for w in &self.weeks {
            ensure!(
                w.first > 0 && w.first <= w.last && w.first_timestamp <= w.last_timestamp,
                "invalid week boundaries"
            );
            if let Some(p) = prev {
                ensure!(
                    p.last.checked_add(1) == Some(w.first) && p.last_timestamp <= w.first_timestamp,
                    "non-contiguous archive"
                );
            }
            if self.version == 2 {
                let week = history::calendar_week(w.first_timestamp);
                ensure!(
                    history::calendar_week(w.last_timestamp) == week
                        && prev.is_none_or(|p| history::calendar_week(p.last_timestamp) < week),
                    "invalid weekly block times"
                );
                let packed = w.packed.as_ref().context("missing week object")?;
                let len = w
                    .files
                    .iter()
                    .try_fold(w.predecessor.bytes, |n, f| n.checked_add(f.bytes))
                    .context("oversized week")?;
                ensure!(
                    packed.bytes == len
                        && packed.sha256.len() == 64
                        && packed.sha256.bytes().all(|c| c.is_ascii_hexdigit())
                        && packed.path == packed_path(w.first, w.last),
                    "bad week object"
                );
            } else {
                ensure!(w.packed.is_none(), "unexpected week object");
            }
            prev = Some(w);
            let prefix = format!("{}/", week_path(w.first));
            ensure!(
                w.predecessor.path == context_path(w.first),
                "invalid predecessor path"
            );
            let mut names = BTreeSet::new();
            for file in &w.files {
                let path = file
                    .path
                    .strip_prefix(&prefix)
                    .context("incorrect week path")?;
                ensure!(
                    database_file(path) && names.insert(path),
                    "invalid or repeated archive file"
                );
            }
            ensure!(
                names.contains("version")
                    && names.contains("lock")
                    && names.iter().any(|s| s.ends_with(".jnl")),
                "incomplete archive files"
            );
        }
        if let Some(w) = prev {
            let h = self.state.height;
            ensure!(
                self.weeks[0].first - 1 <= h && h <= w.last && (self.version == 2 || h == w.last),
                "checkpoint outside the published archive"
            );
        }
        Ok(())
    }

    fn select(&self, archive: bool, from: Option<&str>) -> Result<&[Week]> {
        if !archive {
            ensure!(from.is_none(), "--from requires --archive");
            return Ok(&[]);
        }
        let Some(from) = from else {
            // A fresh checkpoint can start an archive at its first successor.
            return Ok(&self.weeks);
        };
        ensure!(!self.weeks.is_empty(), "release has no archive");
        let date = time::Date::parse(
            from,
            time::macros::format_description!("[year]-[month]-[day]"),
        )
        .context("--from requires YYYY-MM-DD")?;
        let ts = date.midnight().assume_utc().unix_timestamp();
        let start = self
            .weeks
            .partition_point(|w| i128::from(w.last_timestamp) < i128::from(ts));
        ensure!(
            start < self.weeks.len(),
            "--from is later than the published head"
        );
        // An older checkpoint may need an earlier week for local replay.
        let bridge = self.weeks.partition_point(|w| w.last <= self.state.height);
        Ok(&self.weeks[start.min(bridge)..])
    }
}

struct Source<'a> {
    manifest: &'a str,
    web: Option<ureq::Agent>,
}

impl<'a> Source<'a> {
    fn new(manifest: &'a str) -> Self {
        let remote = manifest.starts_with("https://") || manifest.starts_with("http://");
        let web = remote.then(|| {
            ureq::AgentBuilder::new()
                .user_agent(concat!("avalanche-defi-node/", env!("CARGO_PKG_VERSION")))
                .timeout_connect(Duration::from_secs(30))
                .timeout_read(Duration::from_secs(120))
                .build()
        });
        Self { manifest, web }
    }

    fn reader(&self, asset: Option<&str>, offset: u64) -> Result<Box<dyn Read>> {
        if let Some(web) = &self.web {
            let url = match asset {
                Some(name) => {
                    let base = self.manifest.split(['?', '#']).next().unwrap();
                    format!(
                        "{}/{name}",
                        base.rsplit_once('/').context("invalid manifest URL")?.0
                    )
                }
                None => self.manifest.to_owned(),
            };
            let mut request = web.get(&url).set("Accept-Encoding", "identity");
            if offset != 0 {
                request = request.set("Range", &format!("bytes={offset}-"));
            }
            let response = request.call()?;
            if offset != 0 {
                let start = format!("bytes {offset}-");
                ensure!(
                    response.status() == 206
                        && response
                            .header("Content-Range")
                            .is_some_and(|s| s.starts_with(&start)),
                    "server did not resume {} at {offset}",
                    asset.unwrap_or(MANIFEST)
                );
            }
            return Ok(Box::new(response.into_reader()));
        }
        let file = Path::new(self.manifest);
        let path = match asset {
            Some(name) => file.parent().context("invalid manifest file")?.join(name),
            None => file.to_owned(),
        };
        Ok(Box::new(File::open(path)?))
    }

    fn fetch(&self, dst: &Path, asset: &Asset, target: &str) -> Result<()> {
        let path = dst.join(target);
        fs::create_dir_all(path.parent().unwrap())?;
        let mut out = File::create_new(&path)?;
        let mut data = vec![0; 1024 * 1024];
        let mut total = 0u64;
        let mut hash = Sha256::new();
        // A large public checkpoint can outlive an individual HTTP connection.
        // Only resume a partial transfer. Keep hashing the same byte stream.
        if asset.bytes >= 1 << 20 {
            eprintln!("downloading {} ({} bytes)", asset.path, asset.bytes);
        }
        let mut retries = 0;
        'download: loop {
            let mut input = match self.reader(Some(&asset.path), total) {
                Ok(reader) => reader,
                Err(_) if self.web.is_some() && retries < 8 => {
                    retries += 1;
                    std::thread::sleep(Duration::from_secs(retries));
                    continue;
                }
                Err(e) => return Err(e),
            };
            loop {
                let n = match input.read(&mut data) {
                    Ok(0) if total == asset.bytes => break 'download,
                    Ok(0) | Err(_) if self.web.is_some() && total < asset.bytes && retries < 32 => {
                        retries += 1;
                        std::thread::sleep(Duration::from_millis(250));
                        continue 'download;
                    }
                    Ok(0) => break 'download,
                    result => result?,
                };
                total = total.checked_add(n as u64).context("size overflow")?;
                ensure!(total <= asset.bytes, "oversized file {}", asset.path);
                hash.update(&data[..n]);
                out.write_all(&data[..n])?;
            }
        }
        ensure!(
            total == asset.bytes && format!("{:x}", hash.finalize()) == asset.sha256,
            "invalid size or digest for {}",
            asset.path
        );
        Ok(())
    }
}

impl Week {
    // The manifest lists byte lengths in concatenation order. Only the oldest
    // requested week supplies the local BLOCKHASH and gas-clock window.
    fn unpack(&self, source: &Source<'_>, root: &Path, first: bool) -> Result<()> {
        let bundle = self.packed.as_ref().context("unpacked week")?;
        let name = "week.download";
        source.fetch(root, bundle, name)?;
        let mut input = File::open(root.join(name))?;
        let mut buf = vec![0u8; 1024 * 1024];
        for entry in std::iter::once(&self.predecessor).chain(&self.files) {
            let dest = if entry.path == self.predecessor.path {
                CONTEXT
            } else {
                &entry.path
            };
            let mut out = if first || dest != CONTEXT {
                let dest = root.join(dest);
                fs::create_dir_all(dest.parent().unwrap())?;
                Some(File::create_new(dest)?)
            } else {
                None
            };
            let mut hash = Sha256::new();
            let mut left = entry.bytes;
            while left > 0 {
                let n = left.min(buf.len() as u64) as usize;
                input.read_exact(&mut buf[..n])?;
                if let Some(out) = out.as_mut() {
                    out.write_all(&buf[..n])?;
                }
                hash.update(&buf[..n]);
                left -= n as u64;
            }
            ensure!(
                format!("{:x}", hash.finalize()) == entry.sha256,
                "invalid week member {}",
                entry.path
            );
        }
        fs::remove_file(root.join(name))?;
        Ok(())
    }
}

fn check_anchor(history: &History, state: &Checkpoint) -> Result<()> {
    let first = history.first().context("missing published week")?;
    if state.height == first - 1 {
        let b = history.block(first)?.context("missing first block")?;
        ensure!(
            store::hex(&b.parent_hash) == state.hash,
            "wrong parent for published history"
        );
    } else {
        let b = history
            .block(state.height)?
            .context("checkpoint not covered")?;
        ensure!(
            store::hex(&b.hash) == state.hash && store::hex(&b.root) == state.root,
            "archive disagrees with published Firewood checkpoint"
        );
    }
    Ok(())
}

/// Restore a local or HTTP(S) release, selecting whole weeks by UTC chain date.
pub fn restore(db: &Path, manifest: &str, archive: bool, from: Option<&str>) -> Result<()> {
    restore_to(db, manifest, archive, from, None)
}

pub fn restore_to(
    db: &Path,
    manifest: &str,
    archive: bool,
    from: Option<&str>,
    firewood: Option<&Path>,
) -> Result<()> {
    let source = Source::new(manifest);
    ensure!(
        !db.is_symlink()
            && (!db.try_exists()? || (db.is_dir() && fs::read_dir(db)?.next().is_none())),
        "restore requires a new or empty directory"
    );
    let value: serde_json::Value = serde_json::from_reader(std::io::BufReader::new(
        source.reader(None, 0)?.take(32 << 20),
    ))?;
    let manifest = if value["version"] == 2 {
        serde_json::from_value::<Catalog>(value)?.release(archive)?
    } else {
        let m: Manifest = serde_json::from_value(value)?;
        ensure!(m.version == 1, "unsupported manifest");
        m.validate()?;
        m
    };
    let selected = manifest.select(archive, from)?;
    eprintln!(
        "restoring checkpoint {} with {} history file(s)",
        manifest.state.height,
        selected.len()
    );
    let populate = |dir: &Path, split: Option<&Path>| -> Result<()> {
        for f in &manifest.files {
            let mut asset = f.clone();
            if manifest.version == 2 {
                asset.path = format!("{}/{}", manifest.state.height, f.path);
            }
            if let (Some(ext), FIREWOOD) = (split, f.path.as_str()) {
                source.fetch(ext, &asset, "firewood.db")?;
            } else {
                source.fetch(dir, &asset, &f.path)?;
            }
        }
        ensure!(
            locked_checkpoint(dir, split)?.0 == manifest.state,
            "release checkpoint mismatch"
        );
        if let Some(start) = selected.first() {
            if manifest.version == 2 {
                for week in selected {
                    week.unpack(&source, dir, week.first == start.first)?;
                }
            } else {
                source.fetch(dir, &start.predecessor, CONTEXT)?;
                for week in selected {
                    for f in &week.files {
                        source.fetch(dir, f, &f.path)?;
                    }
                }
            }
            let history = History::open(dir.join("archive"))?;
            check_anchor(&history, &manifest.state)?;
            check_parent(&history, &context(dir)?, start.first)?;
            let actual = history.ranges();
            ensure!(actual.len() == selected.len(), "wrong archive week count");
            for (a, b) in actual.iter().zip(selected) {
                ensure!(
                    (a.first, a.last, a.first_timestamp, a.last_timestamp)
                        == (b.first, b.last, b.first_timestamp, b.last_timestamp),
                    "week metadata mismatch"
                );
            }
        }
        Ok(())
    };
    // Stage on each destination device. The checkpoint in db is installed last.
    stage_into(db, true, |dir| match firewood {
        None => populate(dir, None),
        Some(target) => {
            ensure!(
                !target.as_os_str().is_empty()
                    && !target.starts_with(db)
                    && !db.starts_with(target),
                "use separate database and Firewood directories"
            );
            stage_into(target, true, |split| populate(dir, Some(split)))
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fixture(dir: &Path) -> Result<()> {
        timed_fixture(dir, 345598)
    }

    fn timed_fixture(dir: &Path, origin: u64) -> Result<()> {
        use firewood_storage::NodeHashAlgorithm::Ethereum;
        fs::create_dir(dir)?;
        let db = firewood::open(
            dir.join("firewood"),
            Ethereum,
            firewood::db::DbConfig::builder().build(),
        )?;
        db.close()?;
        // Block 3 lands just after Monday 00:00 UTC.
        let mut headers = BTreeMap::new();
        let mut parent = alloy_primitives::B256::ZERO;
        for n in 0..=3 {
            let time = if n <= 1 { origin - 1 + n } else { 345597 + n };
            let h = CHeader {
                number: n,
                parent_hash: parent,
                time,
                time_milliseconds: Some(time * 1000),
                gas_limit: 15_000_000,
                root: store::EMPTY_ROOT.into(),
                receipt_hash: store::EMPTY_ROOT.into(),
                tx_hash: store::EMPTY_ROOT.into(),
                parent_beacon_root: Some(Default::default()),
                base_fee: Some(alloy_primitives::U256::from(u64::MAX)),
                settled_height: Some(n.saturating_sub(1)),
                settled_gas_unix: Some(if n == 2 { origin } else { time - 1 }),
                settled_gas_numerator: Some(0),
                settled_excess: Some(0),
                ..Default::default()
            };
            parent = h.hash();
            headers.insert(n, h);
        }
        fs::write(dir.join("code.bin"), [])?;
        let checkpoint = serde_json::json!({
            "height":1,"hash":store::hex(&headers[&1].hash().0),"network_id":1,
            "root":store::hex(&store::EMPTY_ROOT),"code_bytes":0
        });
        fs::write(dir.join("checkpoint.json"), checkpoint.to_string())?;
        let mut store = store::Store::open(store::Config::existing(dir)?)?;
        let history = History::open(dir.join("archive"))?;
        let mut clock = settled_gas_time(0, 0, headers[&1].time, 0, 0)?;
        save_context(dir, 1, &headers, clock)?;
        for n in 2..=3 {
            let h = &headers[&n];
            let step = sae::clock::step(&clock, h, 0)?;
            clock = step.after;
            let fields = node::layers::clock_fields(h, clock);
            let writes = store::BlockWrites {
                height: n,
                block_hash: h.hash().0,
                ..Default::default()
            };
            let inner = sae::header::encode_block(h, &[], 0, &[]);
            let mut wrapped = vec![1, 2];
            wrapped.extend_from_slice(&inner);
            let mut block = history::Block {
                height: n,
                hash: h.hash().0,
                parent_hash: h.parent_hash.0,
                id: [n as u8; 32],
                parent_id: [n as u8 - 1; 32],
                timestamp: h.time,
                parent_time: headers[&(n - 1)].time,
                base_fee: step.base_fee,
                clock: fields,
                validators: vec![([1; 20], 10)],
                inner,
                wrapped,
                ..Default::default()
            };
            store.publish_final(&writes, None, fields, |view| {
                block.root = view.root();
                history.append(&block, &[], &[]).unwrap();
                Ok(())
            })?;
        }
        store.close()?;
        let p = dir.join("follower/pchain");
        fs::create_dir_all(&p)?;
        fs::write(dir.join("follower/private.key"), "not public")?;
        let pc = pchain::PChain::from_snapshot(&p, pchain::mainnet_snapshot())?;
        fs::write(dir.join(p_file(pc.height())), pc.snapshot_text())?;
        fs::write(
            dir.join(TIP),
            format!(
                "{} {} {} 0 0 - - -\n",
                pc.height(),
                store::hex(&[1; 32]),
                store::hex(&pc.last_id())
            ),
        )?;
        Ok(())
    }

    #[test]
    fn chain_time_outbound_and_independent_catalog_restore() -> Result<()> {
        let root = tempfile::tempdir()?;
        let base = root.path();
        let db = base.join("db");
        let out = base.join("out");
        timed_fixture(&db, 86400)?;
        let mut queue = Outbound::open(&db, &out)?;
        assert!(Outbound::open(&db, &out).is_err());
        let history = History::open(db.join("archive"))?;
        assert!(queue.resume(&history)?);
        assert!(!queue.finalized(&history, 345598, 345599)?);
        assert!(queue.finalized(&history, 345599, 345600)?);
        drop(history);
        queue.checkpoint()?;
        drop(queue);

        let file = out.join("history-2-2");
        let week: Week = serde_json::from_reader(File::open(file.join("week.json"))?)?;
        assert_eq!((week.first, week.last), (2, 2));
        assert!(!out.join("history-3-3").exists());
        let state = out.join("firewood-3");
        assert!(!state.join("follower/private.key").exists());
        assert!(!state.join("archive").exists());
        let latest: Manifest = serde_json::from_reader(File::open(state.join(MANIFEST))?)?;
        assert_eq!(latest.state.height, 3);
        fs::rename(state, base.join("3"))?;
        fs::rename(file.join("history"), base.join("history"))?;
        fs::remove_dir_all(&file)?;
        let mut again = Outbound::open(&db, &out)?;
        assert!(!again.resume(&History::open(db.join("archive"))?)?);
        assert!(!file.exists());
        drop(again);

        // Use the known equal state roots to reproduce a release anchored at H=1.
        let seed = base.join("seed");
        for name in state_files(latest.state.p_height) {
            duplicate(&db, &seed, &name)?;
        }
        File::options()
            .write(true)
            .open(seed.join("firewood.heads"))?
            .set_len(128)?;
        create(&seed, &base.join("1"))?;
        let old: Manifest = serde_json::from_reader(File::open(base.join("1/manifest.json"))?)?;
        let catalog = Catalog {
            version: 2,
            snapshots: vec![old, latest.clone()],
            weeks: vec![week.clone()],
        };
        let path = base.join("catalog.json");
        serde_json::to_writer(File::create_new(&path)?, &catalog)?;
        let src = path.to_str().unwrap();
        let pruned = base.join("pruned");
        fs::create_dir(&pruned)?;
        restore(&pruned, src, false, None)?;
        assert_eq!(checkpoint(&pruned)?.height, 3);
        assert!(!pruned.join("archive").exists());
        let archive = base.join("archive");
        restore(&archive, src, true, None)?;
        let mut store = store::Store::open(store::Config::existing(&archive)?)?;
        assert_eq!(store.height(), 1);
        let state = crate::server::State::new(
            store.finalized(),
            Some(History::open(archive.join("archive"))?),
        )?;
        let hub = crate::server::Hub::new(state, archive.clone());
        hub.recover(&mut store, sae::net::Net::Mainnet)?;
        assert_eq!(store.height(), 2);
        drop(hub);
        store.close()?;
        assert!(Catalog {
            version: 2,
            snapshots: vec![latest],
            weeks: vec![week]
        }
        .release(true)
        .is_err());
        fs::write(base.join("history/2-2.bin"), b"corrupt")?;
        let bad = base.join("bad");
        assert!(restore(&bad, src, true, None).is_err());
        assert!(!bad.exists());
        Ok(())
    }

    #[test]
    fn catch_up_to_durable_archive_without_a_peer() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("state");
        fixture(&path)?;
        // All three blocks have the empty root. Leave only the seed metadata.
        File::options()
            .write(true)
            .open(path.join("firewood.heads"))?
            .set_len(128)?;
        let mut db = store::Store::open(store::Config::existing(&path)?)?;
        assert_eq!(db.height(), 1);
        let history = History::open(path.join("archive"))?;
        let state = crate::server::State::new(db.finalized(), Some(history))?;
        let hub = crate::server::Hub::new(state, path.clone());
        hub.recover(&mut db, sae::net::Net::Mainnet)?;
        assert_eq!(db.height(), 3);
        drop(hub);
        db.close()?;
        Ok(())
    }

    #[test]
    fn resume_an_interrupted_checkpoint_download() -> Result<()> {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}/manifest.json", listener.local_addr()?);
        let server = std::thread::spawn(move || {
            for (status, body) in [
                ("200 OK\r\nContent-Length: 6", "abc"),
                (
                    "206 Partial Content\r\nContent-Length: 3\r\nContent-Range: bytes 3-5/6",
                    "def",
                ),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let request: Vec<_> = BufReader::new(&stream)
                    .lines()
                    .map(Result::unwrap)
                    .take_while(|s| !s.is_empty())
                    .collect();
                assert_eq!(request[0], "GET /code.bin HTTP/1.1");
                assert_eq!(
                    request
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case("range: bytes=3-")),
                    body == "def"
                );
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nConnection: close\r\n\r\n{body}"
                )
                .unwrap();
            }
        });
        let dst = tempfile::tempdir()?;
        let file = Asset {
            path: "code.bin".into(),
            bytes: 6,
            sha256: format!("{:x}", Sha256::digest(b"abcdef")),
        };
        Source::new(&url).fetch(dst.path(), &file, &file.path)?;
        server.join().unwrap();
        assert_eq!(fs::read(dst.path().join("code.bin"))?, b"abcdef");
        Ok(())
    }

    #[test]
    fn publish_stopped_files_without_a_second_database() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path();
        let src = path.join("node");
        fixture(&src)?;
        let out = path.join("catalog");
        let lock = File::open(&src)?;
        lock.try_lock()?;
        assert!(index(&src, &out).is_err());
        drop(lock);
        index(&src, &out)?;
        let file = out.join(MANIFEST);
        let catalog: Manifest = serde_json::from_reader(File::open(&file)?)?;
        assert_eq!(catalog.weeks.len(), 2);
        for asset in catalog
            .files
            .iter()
            .chain(catalog.weeks.iter().flat_map(|w| &w.files))
        {
            assert!(!out.join(&asset.path).exists());
            duplicate(&src, &out, &asset.path)?;
        }
        restore(&path.join("restored"), file.to_str().unwrap(), true, None)?;
        Ok(())
    }

    #[test]
    fn separate_firewood_device_keeps_release_paths_portable() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let src = dir.join("src");
        timed_fixture(&src, 86400)?;
        let release = dir.join("release");
        create(&src, &release)?;
        let file = release.join(MANIFEST);
        let manifest = file.to_str().unwrap();
        let db = dir.join("db");
        let fast = dir.join("fast");
        fs::create_dir(&fast)?;
        restore_to(&db, manifest, true, None, Some(&fast))?;
        assert!(!db.join(FIREWOOD).exists());
        assert!(fast.join("firewood.db").is_file());
        assert!(store::Store::open(store::Config::existing(&db)?).is_err());
        let original = locked_checkpoint(&db, Some(&fast))?.0;
        assert_eq!(original, checkpoint(&src)?);
        let copy = dir.join("portable");
        export(&db, &copy, true, Some(&fast))?;
        assert_eq!(checkpoint(&copy)?, original);
        let index = dir.join("index");
        export(&db, &index, false, Some(&fast))?;
        let m: Manifest = serde_json::from_reader(File::open(index.join(MANIFEST))?)?;
        assert_eq!(m.state, original);
        assert!(m.files.iter().any(|f| f.path == FIREWOOD));
        let out = dir.join("out");
        let mut queue = Outbound::open_with_firewood(&db, &out, Some(&fast))?;
        assert!(queue.resume(&History::open(db.join("archive"))?)?);
        queue.checkpoint()?;
        assert_eq!(checkpoint(&out.join("firewood-3"))?, original);
        let other = dir.join("other");
        assert!(restore_to(&other, manifest, false, None, Some(&fast)).is_err());
        assert!(!other.exists());
        assert_eq!(locked_checkpoint(&db, Some(&fast))?.0, original);
        let bad = dir.join("bad");
        fs::remove_dir_all(release.join(week_path(2)))?;
        assert!(restore_to(&other, manifest, true, None, Some(&bad)).is_err());
        assert!(!other.exists() && !bad.exists());
        Ok(())
    }

    #[test]
    fn private_restore_and_selected_week() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path();
        let src = dir.join("src");
        fixture(&src)?;
        let release = dir.join("release");
        let lock = File::open(&src)?;
        lock.try_lock()?;
        assert!(create(&src, &release).is_err());
        drop(lock);
        create(&src, &release)?;
        assert!(!release.join("follower/private.key").exists());
        let file = release.join(MANIFEST);
        let manifest = file.to_str().unwrap();
        let full = dir.join("full");
        restore(&full, manifest, true, None)?;
        assert_eq!(History::open(full.join("archive"))?.ranges().len(), 2);
        assert_eq!(context(&full)?.0, 1);
        fs::remove_dir_all(release.join(week_path(2)))?;
        let selected = dir.join("selected");
        restore(&selected, manifest, true, Some("1970-01-05"))?;
        assert_eq!(History::open(selected.join("archive"))?.first(), Some(3));
        assert_eq!(context(&selected)?.0, 2);
        let state = dir.join("state");
        restore(&state, manifest, false, None)?;
        assert!(
            state.join(TIP).exists()
                && !state.join("archive").exists()
                && !state.join(CONTEXT).exists()
        );
        let seed = dir.join("seed");
        create(&state, &seed)?;
        let seed_manifest = seed.join(MANIFEST);
        let seed_manifest = seed_manifest.to_str().unwrap();
        let start = dir.join("start");
        assert!(restore(&start, seed_manifest, true, Some("1970-01-05")).is_err());
        restore(&start, seed_manifest, true, None)?;
        assert!(start.join(TIP).exists() && !start.join(CONTEXT).exists());
        let mut bad: Manifest = serde_json::from_reader(File::open(&file)?)?;
        bad.files[0].path = "../outside".into();
        assert!(bad.validate().is_err());
        let failed = dir.join("failed");
        assert!(restore(&failed, manifest, true, None).is_err());
        assert!(!failed.exists());
        fs::write(release.join("code.bin"), [1])?;
        assert!(restore(&failed, manifest, false, None).is_err());
        assert!(!failed.exists());
        Ok(())
    }
}
