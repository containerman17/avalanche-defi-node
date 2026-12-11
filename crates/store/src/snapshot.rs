//! The baker's snapshot file (format in SNAPSHOT.md) and its import into a store directory.

use crate::base::{AcctRec, Base, Writer};
use crate::node::Hasher;
use crate::overlay::{Overlay, View};
use crate::trie::{depth_for, CutTrie, SHALLOW_MAX};
use crate::types::*;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

pub const MAGIC: &[u8; 8] = b"AVAXSNP1";
pub const TMAGIC: &[u8; 8] = b"AVAXSNPE";
pub const HDR: usize = 512;
pub const TRL: usize = 64;
const MAX_CHUNK: usize = 1 << 20;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapHeader {
    pub five_fields: bool,
    pub network_id: u32,
    pub evm_chain_id: u64,
    pub exec_height: u64,
    pub exec_block_hash: H256,
    pub state_root: H256,
    pub header_height: u64,
    pub header_hash: H256,
    pub n_accounts: u64,
    pub n_slots: u64,
    pub n_codes: u64,
    pub state_off: u64,
    pub state_len: u64,
    pub code_off: u64,
    pub code_len: u64,
}

fn be(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_be_bytes());
}
fn rd(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
}

impl SnapHeader {
    pub fn encode(&self) -> [u8; HDR] {
        let mut b = [0u8; HDR];
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&1u32.to_be_bytes());
        b[12..16].copy_from_slice(&(self.five_fields as u32).to_be_bytes());
        b[16..20].copy_from_slice(&self.network_id.to_be_bytes());
        be(&mut b, 24, self.evm_chain_id);
        be(&mut b, 32, self.exec_height);
        b[40..72].copy_from_slice(&self.exec_block_hash);
        b[72..104].copy_from_slice(&self.state_root);
        be(&mut b, 104, self.header_height);
        b[112..144].copy_from_slice(&self.header_hash);
        for (i, v) in [self.n_accounts, self.n_slots, self.n_codes, self.state_off, self.state_len, self.code_off, self.code_len].iter().enumerate() {
            be(&mut b, 144 + 8 * i, *v);
        }
        let c = crc32c::crc32c(&b[..508]);
        b[508..].copy_from_slice(&c.to_be_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Result<SnapHeader> {
        if b.len() < HDR || &b[..8] != MAGIC {
            return corrupt("snapshot: magic");
        }
        if crc32c::crc32c(&b[..508]) != u32::from_be_bytes(b[508..512].try_into().unwrap()) {
            return corrupt("snapshot: header crc");
        }
        if u32::from_be_bytes(b[8..12].try_into().unwrap()) != 1 {
            return corrupt("snapshot: version");
        }
        let flags = u32::from_be_bytes(b[12..16].try_into().unwrap());
        if flags & !1 != 0 {
            return corrupt("snapshot: flags");
        }
        Ok(SnapHeader {
            five_fields: flags & 1 != 0,
            network_id: u32::from_be_bytes(b[16..20].try_into().unwrap()),
            evm_chain_id: rd(b, 24),
            exec_height: rd(b, 32),
            exec_block_hash: b[40..72].try_into().unwrap(),
            state_root: b[72..104].try_into().unwrap(),
            header_height: rd(b, 104),
            header_hash: b[112..144].try_into().unwrap(),
            n_accounts: rd(b, 144),
            n_slots: rd(b, 152),
            n_codes: rd(b, 160),
            state_off: rd(b, 168),
            state_len: rd(b, 176),
            code_off: rd(b, 184),
            code_len: rd(b, 192),
        })
    }
}

/// Writes a snapshot (the Rust reference writer; the Go baker writes the same bytes).
pub struct SnapWriter {
    f: BufWriter<File>,
    h: SnapHeader,
    chunk: Vec<u8>,
    crcs: Vec<u8>,
    pos: u64,
    in_code: bool,
    cur_acct: Option<H256>,
}

impl SnapWriter {
    pub fn create(path: &Path, h: SnapHeader) -> Result<SnapWriter> {
        let mut f = BufWriter::with_capacity(1 << 20, File::create(path)?);
        f.write_all(&[0u8; HDR])?;
        Ok(SnapWriter { f, h, chunk: Vec::with_capacity(MAX_CHUNK), crcs: Vec::new(), pos: HDR as u64, in_code: false, cur_acct: None })
    }

    fn flush_chunk(&mut self) -> Result<()> {
        if self.chunk.is_empty() {
            return Ok(());
        }
        let c = crc32c::crc32c(&self.chunk);
        self.f.write_all(&(self.chunk.len() as u32).to_be_bytes())?;
        self.f.write_all(&self.chunk)?;
        self.f.write_all(&c.to_be_bytes())?;
        self.crcs.extend_from_slice(&c.to_be_bytes());
        self.pos += 8 + self.chunk.len() as u64;
        self.chunk.clear();
        Ok(())
    }

    fn room(&mut self, n: usize, slot: bool) -> Result<()> {
        if self.chunk.len() + n > MAX_CHUNK {
            self.flush_chunk()?;
            if slot {
                self.chunk.push(3);
                self.chunk.extend_from_slice(&self.cur_acct.unwrap());
            }
        }
        Ok(())
    }

    pub fn account(&mut self, hash: &H256, a: &Account, storage_root: &H256) -> Result<()> {
        self.room(138, false)?;
        self.chunk.push(1);
        self.chunk.extend_from_slice(hash);
        self.chunk.extend_from_slice(&a.nonce.to_be_bytes());
        self.chunk.extend_from_slice(&a.balance);
        self.chunk.extend_from_slice(&a.code_hash);
        self.chunk.extend_from_slice(storage_root);
        self.chunk.push(a.multicoin as u8);
        self.cur_acct = Some(*hash);
        self.h.n_accounts += 1;
        Ok(())
    }

    pub fn slot(&mut self, slot_hash: &H256, v: &H256) -> Result<()> {
        let t = trim(v);
        self.room(34 + t.len(), true)?;
        self.chunk.push(2);
        self.chunk.extend_from_slice(slot_hash);
        self.chunk.push(t.len() as u8);
        self.chunk.extend_from_slice(t);
        self.h.n_slots += 1;
        Ok(())
    }

    pub fn code(&mut self, hash: &H256, code: &[u8]) -> Result<()> {
        if !self.in_code {
            self.flush_chunk()?;
            self.h.state_off = HDR as u64;
            self.h.state_len = self.pos - HDR as u64;
            self.in_code = true;
        }
        self.room(37 + code.len(), false)?;
        self.chunk.push(4);
        self.chunk.extend_from_slice(hash);
        self.chunk.extend_from_slice(&(code.len() as u32).to_be_bytes());
        self.chunk.extend_from_slice(code);
        self.h.n_codes += 1;
        Ok(())
    }

    pub fn finish(mut self) -> Result<SnapHeader> {
        if !self.in_code {
            self.flush_chunk()?;
            self.h.state_off = HDR as u64;
            self.h.state_len = self.pos - HDR as u64;
        }
        self.flush_chunk()?;
        self.h.code_off = self.h.state_off + self.h.state_len;
        self.h.code_len = self.pos - self.h.code_off;
        let mut t = [0u8; TRL];
        t[..8].copy_from_slice(TMAGIC);
        t[8..12].copy_from_slice(&crc32c::crc32c(&self.crcs).to_be_bytes());
        be(&mut t, 16, self.h.n_accounts);
        be(&mut t, 24, self.h.n_slots);
        be(&mut t, 32, self.h.n_codes);
        let c = crc32c::crc32c(&t[..60]);
        t[60..].copy_from_slice(&c.to_be_bytes());
        self.f.write_all(&t)?;
        let hb = self.h.encode();
        let mut f = self.f.into_inner().map_err(|e| Error::Io(e.into_error()))?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(&hb)?;
        f.sync_all()?;
        Ok(self.h)
    }
}

/// Reads a section's chunks in order.
struct Chunks<R: Read> {
    r: R,
    left: u64,
    buf: Vec<u8>,
    crcs: Vec<u8>,
}

impl<R: Read> Chunks<R> {
    fn next(&mut self) -> Result<Option<&[u8]>> {
        if self.left == 0 {
            return Ok(None);
        }
        let mut l = [0u8; 4];
        self.r.read_exact(&mut l)?;
        let n = u32::from_be_bytes(l) as usize;
        if n == 0 || n > MAX_CHUNK || (n as u64 + 8) > self.left {
            return corrupt("snapshot: chunk length");
        }
        self.buf.resize(n, 0);
        self.r.read_exact(&mut self.buf)?;
        let mut c = [0u8; 4];
        self.r.read_exact(&mut c)?;
        if crc32c::crc32c(&self.buf) != u32::from_be_bytes(c) {
            return corrupt("snapshot: chunk crc");
        }
        self.crcs.extend_from_slice(&c);
        self.left -= n as u64 + 8;
        Ok(Some(&self.buf))
    }
}

pub struct ImportReport {
    pub header: SnapHeader,
    pub deep_tries: usize,
    pub secs: f64,
}

/// Imports a snapshot into an empty store directory. The base is written from the stream,
/// every storage root and the account root are recomputed; on any mismatch the output is
/// deleted and the import fails.
pub fn import(snap: &Path, cfg: &crate::Config) -> Result<ImportReport> {
    let t0 = std::time::Instant::now();
    std::fs::create_dir_all(&cfg.dir)?;
    if std::fs::read_dir(&cfg.dir)?.next().is_some() {
        return Err(Error::Invalid("import: target directory not empty".into()));
    }
    let r = import_inner(snap, cfg);
    if r.is_err() {
        // refuse: leave nothing a node could open
        for e in std::fs::read_dir(&cfg.dir)?.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let (header, deep_tries) = r?;
    Ok(ImportReport { header, deep_tries, secs: t0.elapsed().as_secs_f64() })
}

fn import_inner(snap: &Path, cfg: &crate::Config) -> Result<(SnapHeader, usize)> {
    let mut f = File::open(snap)?;
    let size = f.metadata()?.len();
    let mut hb = [0u8; HDR];
    f.read_exact(&mut hb)?;
    let h = SnapHeader::decode(&hb)?;
    if h.five_fields != cfg.five_fields {
        return Err(Error::Invalid("import: five_fields differs from the config".into()));
    }
    if h.state_off != HDR as u64 || h.code_off != h.state_off + h.state_len || h.code_off + h.code_len + TRL as u64 != size {
        return corrupt("snapshot: sections do not tile the file");
    }
    let mut tb = [0u8; TRL];
    f.seek(SeekFrom::Start(size - TRL as u64))?;
    f.read_exact(&mut tb)?;
    if &tb[..8] != TMAGIC || crc32c::crc32c(&tb[..60]) != u32::from_be_bytes(tb[60..].try_into().unwrap()) {
        return corrupt("snapshot: trailer");
    }
    if (rd(&tb, 16), rd(&tb, 24), rd(&tb, 32)) != (h.n_accounts, h.n_slots, h.n_codes) {
        return corrupt("snapshot: trailer counts differ from the header");
    }
    f.seek(SeekFrom::Start(HDR as u64))?;
    let mut ch = Chunks { r: BufReader::with_capacity(4 << 20, f), left: h.state_len, buf: Vec::new(), crcs: Vec::new() };
    let base_path = cfg.dir.join(format!("base-{:020}.bin", h.exec_height));
    let mut w = Writer::create(&base_path, h.n_accounts)?;
    let (mut na, mut ns, mut nc) = (0u64, 0u64, 0u64);
    let mut cur: Option<H256> = None;
    let mut last_slot: Option<H256> = None;
    let mut first_rec = true;
    while let Some(c) = ch.next()? {
        let mut p = 0;
        let mut chunk_start = true;
        while p < c.len() {
            match c[p] {
                1 if p + 138 <= c.len() => {
                    let b = &c[p + 1..p + 138];
                    let hash: H256 = b[..32].try_into().unwrap();
                    if b[136] & !1 != 0 {
                        return corrupt("snapshot: account flags");
                    }
                    let acct = Account {
                        nonce: u64::from_be_bytes(b[32..40].try_into().unwrap()),
                        balance: b[40..72].try_into().unwrap(),
                        code_hash: b[72..104].try_into().unwrap(),
                        multicoin: b[136] & 1 != 0,
                    };
                    let sr: H256 = b[104..136].try_into().unwrap();
                    w.add_account(&AcctRec { hash, acct, storage_root: sr }).map_err(|_| Error::Corrupt("snapshot: accounts not ascending".into()))?;
                    cur = Some(hash);
                    last_slot = None;
                    na += 1;
                    p += 138;
                }
                2 if p + 34 <= c.len() => {
                    if chunk_start && !first_rec {
                        return corrupt("snapshot: chunk starts with a slot without continuation");
                    }
                    let vl = c[p + 33] as usize;
                    if vl == 0 || vl > 32 || p + 34 + vl > c.len() {
                        return corrupt("snapshot: slot value length");
                    }
                    let a = cur.ok_or(Error::Corrupt("snapshot: slot before any account".into()))?;
                    let s: H256 = c[p + 1..p + 33].try_into().unwrap();
                    if last_slot.is_some_and(|l| l >= s) {
                        return corrupt("snapshot: slots not ascending");
                    }
                    if c[p + 34] == 0 {
                        return corrupt("snapshot: slot value not trimmed");
                    }
                    let mut v = [0u8; 32];
                    v[32 - vl..].copy_from_slice(&c[p + 34..p + 34 + vl]);
                    w.add_slot(&a, &s, &v)?;
                    last_slot = Some(s);
                    ns += 1;
                    p += 34 + vl;
                }
                3 if p + 33 <= c.len() => {
                    if !chunk_start || cur != Some(c[p + 1..p + 33].try_into().unwrap()) {
                        return corrupt("snapshot: bad continuation");
                    }
                    p += 33;
                    chunk_start = false;
                    continue;
                }
                _ => return corrupt("snapshot: state record"),
            }
            chunk_start = false;
            first_rec = false;
        }
    }
    let mut cr = Chunks { r: ch.r, left: h.code_len, buf: Vec::new(), crcs: ch.crcs };
    while let Some(c) = cr.next()? {
        let mut p = 0;
        while p < c.len() {
            if c[p] != 4 || p + 37 > c.len() {
                return corrupt("snapshot: code record");
            }
            let hash: H256 = c[p + 1..p + 33].try_into().unwrap();
            let n = u32::from_be_bytes(c[p + 33..p + 37].try_into().unwrap()) as usize;
            if p + 37 + n > c.len() {
                return corrupt("snapshot: code length");
            }
            let code = &c[p + 37..p + 37 + n];
            if crate::keccak::keccak256(code) != hash {
                return corrupt("snapshot: code hash");
            }
            w.add_code(&hash, code).map_err(|_| Error::Corrupt("snapshot: codes not ascending".into()))?;
            nc += 1;
            p += 37 + n;
        }
    }
    if crc32c::crc32c(&cr.crcs) != u32::from_be_bytes(tb[8..12].try_into().unwrap()) {
        return corrupt("snapshot: crc of chunk crcs");
    }
    if (na, ns, nc) != (h.n_accounts, h.n_slots, h.n_codes) {
        return corrupt("snapshot: counts differ from the header");
    }
    w.finish(h.five_fields, h.network_id as u64, h.exec_height, h.exec_block_hash, h.state_root)?;
    let base = Arc::new(Base::open(&base_path)?);
    let (acct, tries) = verify_base(&base, h.five_fields)?;
    if acct.root() != h.state_root {
        return Err(Error::RootMismatch { what: "snapshot account root".into(), want: h.state_root, got: acct.root() });
    }
    let n = tries.len();
    crate::top::write(&cfg.dir.join(format!("top-{:020}.bin", h.exec_height)), h.exec_height, &h.state_root, &acct, &tries)?;
    crate::store::write_manifest(&cfg.dir, h.exec_height)?;
    Ok((h, n))
}

/// Recomputes every storage root of the base (each must equal its account record) and
/// builds the account trie. Returns the account trie and the cut storage tries.
pub fn verify_base(base: &Arc<Base>, five_fields: bool) -> Result<(CutTrie, HashMap<H256, Arc<CutTrie>>)> {
    let empty_tries = HashMap::new();
    let ov = Overlay::default();
    let rd = crate::frontier::Reader::new(base.clone());
    let v = View { base: &rd, layers: [None, Some(&ov), None], tries: &empty_tries, five_fields };
    let n = base.h.n_accounts;
    const BATCH: u64 = 1 << 16;
    let res: Vec<Result<Vec<(H256, CutTrie)>>> = (0..n.div_ceil(BATCH))
        .into_par_iter()
        .map_init(Hasher::default, |hs, bi| {
            let mut deep = Vec::new();
            for i in bi * BATCH..((bi + 1) * BATCH).min(n) {
                let r = base.acct_at(i)?;
                let kv = v.slots_range(&r.hash, &[0; 32], None)?;
                let (root, t) = if kv.len() as u64 > SHALLOW_MAX {
                    let t = CutTrie::build(&v.storage_source(&r.hash), depth_for(kv.len() as u64), hs)?;
                    (t.root(), Some(t))
                } else {
                    let keys: Vec<H256> = kv.iter().map(|x| x.0).collect();
                    let mut vals = Vec::new();
                    let mut ends = Vec::new();
                    for (_, x) in &kv {
                        storage_leaf(&mut vals, x);
                        ends.push(vals.len());
                    }
                    let mut vs = Vec::with_capacity(ends.len());
                    let mut s = 0;
                    for e in ends {
                        vs.push(&vals[s..e]);
                        s = e;
                    }
                    (hs.range(&keys, &vs, 0).root_hash(), None)
                };
                if root != r.storage_root {
                    return Err(Error::RootMismatch { what: format!("storage root of account {}", hex(&r.hash)), want: r.storage_root, got: root });
                }
                if let Some(t) = t {
                    deep.push((r.hash, t));
                }
            }
            Ok(deep)
        })
        .collect();
    let mut tries = HashMap::new();
    for r in res {
        for (k, t) in r? {
            tries.insert(k, Arc::new(t));
        }
    }
    // the account trie rounds its depth up: a cut of ~500 accounts rehashed on every touch was
    // 5.5 of 6.3 ms per block at 2M accounts (memos rarely survive the epoch for accounts)
    let d = if crate::knob::on("acctround") { depth_for(n) } else { crate::trie::depth_ceil(n) };
    let acct = CutTrie::build(&v, d, &mut Hasher::default())?;
    Ok((acct, tries))
}
