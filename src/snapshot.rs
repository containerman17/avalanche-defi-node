//! Stopped releases. A standalone copy recovers only the private staging
//! directory. The low-space publisher opens the stopped database in place.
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
    path::Path,
    sync::Arc,
    time::Duration,
};

const STATE: &[&str] = &[
    "checkpoint.json",
    "firewood/firewood.db",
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Week {
    first: u64,
    last: u64,
    first_timestamp: u64,
    last_timestamp: u64,
    predecessor: Asset,
    files: Vec<Asset>,
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    network: u64,
    height: u64,
    hash: String,
    root: String,
    p_height: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    state: Checkpoint,
    files: Vec<Asset>,
    weeks: Vec<Week>,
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
    locked_checkpoint(dir).map(|(state, _)| state)
}

fn locked_checkpoint(dir: &Path) -> Result<(Checkpoint, Arc<File>)> {
    let config = store::Config::existing(dir)?;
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

fn describe(dir: &Path, path: String) -> Result<Asset> {
    let mut file = File::open(dir.join(&path))?;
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
    ensure!(
        !out.try_exists()?,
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
        });
    }
    Ok(weeks)
}

/// Produce a self-contained release in a new directory, with no node identity.
pub fn create(db: &Path, out: &Path) -> Result<()> {
    export(db, out, true)
}

/// Generate only a manifest and the predecessor contexts. Keep the node stopped
/// until the files named by the manifest have been uploaded and verified.
pub fn index(db: &Path, out: &Path) -> Result<()> {
    export(db, out, false)
}

fn export(db: &Path, out: &Path, copy: bool) -> Result<()> {
    ensure!(
        !db.is_symlink() && !db.join("HALT").try_exists()?,
        "invalid or halted database"
    );
    let network = store::Config::existing(db)?.network_id;
    let p = p_height(db, network)?;
    staged(out, |dir| {
        let paths = state_files(p);
        let (source, state, _lock) = if copy {
            let lock = Arc::new(File::open(db)?);
            lock.try_lock()
                .context("stop the node before taking a snapshot")?;
            for name in &paths {
                duplicate(db, dir, name)?;
            }
            (dir, checkpoint(dir)?, lock)
        } else {
            for name in &paths {
                check_source(db, name)?;
            }
            let (state, lock) = locked_checkpoint(db)?;
            (db, state, lock)
        };
        ensure!(p == state.p_height, "P checkpoint changed during export");
        let weeks = make_weeks(db, source, dir, &state)?;
        let files = paths
            .into_iter()
            .map(|p| describe(source, p))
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
            self.version == 1 && matches!(self.state.network, 1 | 5),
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
            ensure!(w.last == self.state.height, "incomplete archive tail");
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
        Ok(&self.weeks[start..])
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
        let mut retries = 0;
        'download: loop {
            let mut input = self.reader(Some(&asset.path), total)?;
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

/// Restore a local or HTTP(S) release, selecting whole weeks by UTC chain date.
pub fn restore(db: &Path, manifest: &str, archive: bool, from: Option<&str>) -> Result<()> {
    let source = Source::new(manifest);
    let manifest: Manifest =
        serde_json::from_reader(std::io::BufReader::new(source.reader(None, 0)?))?;
    manifest.validate()?;
    let selected = manifest.select(archive, from)?;
    staged(db, |dir| {
        for f in &manifest.files {
            source.fetch(dir, f, &f.path)?;
        }
        ensure!(
            checkpoint(dir)? == manifest.state,
            "release checkpoint mismatch"
        );
        if let Some(start) = selected.first() {
            source.fetch(dir, &start.predecessor, CONTEXT)?;
            for week in selected {
                for f in &week.files {
                    source.fetch(dir, f, &f.path)?;
                }
            }
            let history = History::open(dir.join("archive"))?;
            check_head(&history, &manifest.state)?;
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
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fixture(dir: &Path) -> Result<()> {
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
            let time = 345597 + n;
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
                settled_gas_unix: Some(time - 1),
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
