//! Text snapshot: a header, one staker per line in a stable order, the
//! validator set history of the window, and a sha256 line over all bytes
//! before it.
//!
//! ```text
//! pchain-snapshot 1
//! network fuji
//! height 307924
//! block <cb58 block id>
//! time <unix seconds of chain time>
//! supply <primary network current supply, nAVAX>
//! stakers <n>
//! # kind node tx weight start end reward shares delegatee_reward compound_shares next_period
//! V|A|D|S ...                      (sorted by node bytes, V/A then D then S, then tx bytes)
//! history <k> from <lowest answerable height>
//! H <height> <node> <weight>       (first height: the full set; later: changes, weight 0 = removed)
//! sha256 <hex>
//! ```

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{id32, Error, Kind, Network, NodeId, Result, SeedHistory, Staker, State, TxId, ValidatorSet, FUJI, MAINNET};

const MAGIC: &str = "pchain-snapshot 1\n";
const COLUMNS: &str = "# kind node tx weight start end reward shares delegatee_reward compound_shares next_period\n";

pub(crate) struct Loaded {
    pub net: Network,
    pub st: State,
    pub history: Vec<(u64, ValidatorSet)>,
    pub history_from: u64,
    pub seed: Option<SeedHistory>,
}

pub(crate) fn unpack(b: &[u8]) -> Result<Vec<u8>> {
    if b.starts_with(MAGIC.as_bytes()) {
        return Ok(b.to_vec());
    }
    miniz_oxide::inflate::decompress_to_vec_zlib(b).map_err(|e| Error::Snapshot(format!("inflate: {e:?}")))
}

fn rank(k: Kind) -> u8 {
    match k {
        Kind::Validator | Kind::AutoRenewed => 0,
        Kind::Delegator => 1,
        Kind::Subnet => 2,
    }
}

pub(crate) fn format(net: &Network, st: &State, history: &[(u64, &ValidatorSet)], history_from: u64) -> String {
    let mut v: Vec<&Staker> = st.stakers.values().collect();
    v.sort_by(|a, b| a.node.cmp(&b.node).then(rank(a.kind).cmp(&rank(b.kind))).then(a.tx.cmp(&b.tx)));
    let mut s = String::with_capacity(200 * v.len() + 256);
    s.push_str(MAGIC);
    let _ = write!(
        s,
        "network {}\nheight {}\nblock {}\ntime {}\nsupply {}\nstakers {}\n",
        net.name,
        st.height,
        crate::cb58::encode(&st.id),
        st.time,
        st.supply,
        v.len()
    );
    s.push_str(COLUMNS);
    for x in v {
        let (k, rest) = match x.kind {
            Kind::Validator => ('V', format!("{} {} - -", x.shares, x.delegatee)),
            Kind::AutoRenewed => ('A', format!("{} {} {} {}", x.shares, x.delegatee, x.compound, x.period)),
            Kind::Delegator => ('D', "- - - -".into()),
            Kind::Subnet => ('S', "- - - -".into()),
        };
        let _ = writeln!(s, "{k} {} {} {} {} {} {} {rest}", x.node, x.tx, x.weight, x.start, x.end, x.reward);
    }
    let mut lines = Vec::new();
    let mut prev: Option<&ValidatorSet> = None;
    for (h, set) in history {
        match prev {
            None => lines.extend(set.validators.iter().map(|(n, w)| (*h, *n, *w))),
            Some(p) => {
                let old: BTreeMap<_, _> = p.validators.iter().copied().collect();
                let new: BTreeMap<_, _> = set.validators.iter().copied().collect();
                for (n, w) in &new {
                    if old.get(n) != Some(w) {
                        lines.push((*h, *n, *w));
                    }
                }
                for n in old.keys().filter(|n| !new.contains_key(n)) {
                    lines.push((*h, *n, 0));
                }
                let from = lines.len() - lines.iter().rev().take_while(|l| l.0 == *h).count();
                lines[from..].sort();
            }
        }
        prev = Some(set);
    }
    if lines.is_empty() {
        s.push_str("history 0\n");
    } else {
        let _ = writeln!(s, "history {} from {}", lines.len(), history_from);
        for (h, n, w) in lines {
            let _ = writeln!(s, "H {h} {n} {w}");
        }
    }
    let sum = Sha256::digest(s.as_bytes());
    s.push_str("sha256 ");
    for b in sum {
        let _ = write!(s, "{b:02x}");
    }
    s.push('\n');
    s
}

fn bad(m: impl Into<String>) -> Error {
    Error::Snapshot(m.into())
}

fn field<'a>(line: Option<&'a str>, key: &str) -> Result<&'a str> {
    line.and_then(|l| l.strip_prefix(key)).and_then(|l| l.strip_prefix(' ')).ok_or_else(|| bad(format!("missing {key}")))
}

fn num<T: std::str::FromStr>(s: &str) -> Result<T> {
    s.parse().map_err(|_| bad(format!("bad number {s}")))
}

pub(crate) fn parse(b: &[u8], window: u64) -> Result<Loaded> {
    let text = std::str::from_utf8(b).map_err(|_| bad("not utf-8"))?;
    if !text.starts_with(MAGIC) || !text.ends_with('\n') {
        return Err(bad("not a snapshot or torn"));
    }
    let body_end = text[..text.len() - 1].rfind('\n').map(|i| i + 1).ok_or_else(|| bad("torn"))?;
    let (body, last) = text.split_at(body_end);
    let want = last.strip_prefix("sha256 ").map(str::trim_end).ok_or_else(|| bad("no checksum line"))?;
    let got: String = Sha256::digest(body.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    if want != got {
        return Err(bad("checksum mismatch"));
    }
    let mut it = body.lines().skip(1);
    let net = match field(it.next(), "network")? {
        "fuji" => FUJI,
        "mainnet" => MAINNET,
        n => return Err(bad(format!("network {n}"))),
    };
    let height: u64 = num(field(it.next(), "height")?)?;
    let id = id32(field(it.next(), "block")?)?;
    let time: u64 = num(field(it.next(), "time")?)?;
    let supply: u64 = num(field(it.next(), "supply")?)?;
    let n: usize = num(field(it.next(), "stakers")?)?;
    if it.next() != Some(COLUMNS.trim_end()) {
        return Err(bad("column line"));
    }
    let mut st = State {
        height,
        id,
        time,
        supply,
        stakers: HashMap::with_capacity(n),
        validator_tx: HashMap::new(),
        weights: BTreeMap::new(),
    };
    let mut delegators = Vec::new();
    for _ in 0..n {
        let line = it.next().ok_or_else(|| bad("short staker list"))?;
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() != 11 {
            return Err(bad(format!("staker line: {line}")));
        }
        let kind = match f[0] {
            "V" => Kind::Validator,
            "A" => Kind::AutoRenewed,
            "D" => Kind::Delegator,
            "S" => Kind::Subnet,
            k => return Err(bad(format!("kind {k}"))),
        };
        let opt = |s: &str| -> Result<u64> { if s == "-" { Ok(0) } else { num(s) } };
        let s = Staker {
            kind,
            node: f[1].parse()?,
            tx: TxId(id32(f[2])?),
            weight: num(f[3])?,
            start: num(f[4])?,
            end: num(f[5])?,
            reward: num(f[6])?,
            shares: opt(f[7])? as u32,
            delegatee: opt(f[8])?,
            compound: opt(f[9])? as u32,
            period: opt(f[10])?,
        };
        // Delegators after all validators, so the validator check holds.
        if kind == Kind::Delegator {
            delegators.push(s);
        } else {
            st.add(s)?;
        }
    }
    for s in delegators {
        st.add(s)?;
    }
    let head = it.next().ok_or_else(|| bad("no history line"))?;
    let mut history: Vec<(u64, ValidatorSet)> = Vec::new();
    let history_from;
    let mut seed = None;
    if head == "history 0" {
        history.push((height, ValidatorSet::new(&st.weights)));
        history_from = height;
    } else {
        let f: Vec<&str> = head.split(' ').collect();
        if f.len() != 4 || f[0] != "history" || f[2] != "from" {
            return Err(bad(format!("history line: {head}")));
        }
        let k: usize = num(f[1])?;
        history_from = num(f[3])?;
        // A supplied archive seed may precede the C checkpoint by months.
        // Build heaps only for the live window, keep older changes as rows.
        let cutoff = height.saturating_sub(window);
        if history_from < cutoff {
            seed = Some(SeedHistory { from: history_from, changes: Default::default() });
        }
        let mut cur: BTreeMap<NodeId, u64> = BTreeMap::new();
        let mut at: Option<u64> = None;
        for _ in 0..k {
            let line = it.next().ok_or_else(|| bad("short history"))?;
            let f: Vec<&str> = line.split(' ').collect();
            if f.len() != 4 || f[0] != "H" {
                return Err(bad(format!("history entry: {line}")));
            }
            let h: u64 = num(f[1])?;
            if at.is_some_and(|a| h < a) || h > height {
                return Err(bad("history out of order"));
            }
            if at.is_none() && h > history_from {
                return Err(bad("history does not cover its range"));
            }
            if let Some(a) = at.filter(|&a| h != a && h > cutoff) {
                history.push((a, ValidatorSet::new(&cur)));
            }
            at = Some(h);
            let node = f[2].parse()?;
            let w: u64 = num(f[3])?;
            if let Some(seed) = &mut seed {
                seed.changes.push_back((h, node, w));
            }
            if w == 0 {
                cur.remove(&node);
            } else {
                cur.insert(node, w);
            }
        }
        history.push((at.ok_or_else(|| bad("empty history"))?, ValidatorSet::new(&cur)));
        if cur != st.weights {
            return Err(bad("history does not end at the staker set"));
        }
        if history_from > height {
            return Err(bad("history does not cover its range"));
        }
    }
    if it.next().is_some() {
        return Err(bad("trailing lines"));
    }
    Ok(Loaded { net, st, history, history_from, seed })
}

/// Local snapshot files in `dir`, newest first.
pub(crate) fn local_files(dir: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let mut v = Vec::new();
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(v),
        Err(e) => return Err(e.into()),
    };
    for e in rd {
        let e = e?;
        let name = e.file_name();
        let Some(h) = name.to_str().and_then(|n| n.strip_prefix("snapshot-")).and_then(|n| n.strip_suffix(".txt")) else {
            continue;
        };
        if let Ok(h) = h.parse::<u64>() {
            v.push((h, e.path()));
        }
    }
    v.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(v)
}

/// Durable write: temp file, fsync, rename, fsync dir; then keep the newest two.
pub(crate) fn write_local(dir: &Path, height: u64, bytes: &[u8]) -> Result<PathBuf> {
    let path = dir.join(format!("snapshot-{height}.txt"));
    let tmp = dir.join(format!("snapshot-{height}.txt.tmp"));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &path)?;
    File::open(dir)?.sync_all()?;
    for (_, old) in local_files(dir)?.into_iter().skip(2) {
        fs::remove_file(old)?;
    }
    Ok(path)
}
