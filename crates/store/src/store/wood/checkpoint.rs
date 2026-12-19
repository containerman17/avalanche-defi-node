use crate::{corrupt, hex32, Error, Result, H256};
use serde_json::Value;
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::Path;

const HEADS: &str = "firewood.heads";
const RECORD: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Block {
    pub height: u64,
    pub hash: H256,
    pub root: H256,
    pub delta_len: u64,
}

pub(in crate::store) struct Seed {
    pub network_id: u64,
    pub(super) block: Block,
    pub(super) code_bytes: u64,
}

fn hash(s: &Value) -> Result<H256> {
    let s = s.as_str().unwrap_or_default();
    let mut bytes = [0; 32];
    ::hex::decode_to_slice(s.strip_prefix("0x").unwrap_or(s), &mut bytes)
        .map_err(|_| Error::Corrupt("checkpoint.json hash".into()))?;
    Ok(bytes)
}

impl Seed {
    pub(in crate::store) fn read(dir: &Path) -> Result<Self> {
        let json: Value = serde_json::from_slice(&fs::read(dir.join("checkpoint.json"))?)
            .map_err(|e| Error::Corrupt(format!("checkpoint.json: {e}")))?;
        let height = json["height"].as_u64().unwrap_or(0);
        let hash = hash(&json["hash"])?;
        if height == 0 || height >= u64::MAX - 256 || hash == [0; 32] {
            return corrupt("invalid Firewood checkpoint");
        }
        // The original Go seed names only its block. A later SAE header binds the root.
        let known = height == 103_134_336 && json.get("network_id").is_none_or(|v| v.as_u64() == Some(1));
        let (network_id, root, code_bytes) = if known {
            let root = hex32("adccede02db97b27e9455aa9425569c0193e4e479e8aae8784552654d5fb8c1e");
            if hash != hex32("b4715534329829722531d186ccdb9d433e03a2d2e8bd62dfde14950b0437ef25")
                || json.get("root").is_some_and(|v| self::hash(v).ok() != Some(root))
                || json.get("code_bytes").is_some_and(|v| v.as_u64() != Some(3_198_990_297))
            {
                return corrupt("incorrect mainnet Firewood checkpoint");
            }
            (1, root, 3_198_990_297)
        } else {
            let network = match json["network_id"].as_u64() {
                Some(id @ (1 | 5)) => id,
                _ => return corrupt("checkpoint.json needs network_id 1 or 5"),
            };
            let bytes = json["code_bytes"]
                .as_u64()
                .ok_or_else(|| Error::Corrupt("checkpoint.json needs code_bytes".into()))?;
            (network, self::hash(&json["root"])?, bytes)
        };
        Ok(Self {
            network_id,
            block: Block {
                height,
                hash,
                root,
                delta_len: 0,
            },
            code_bytes,
        })
    }
}

// Firewood 9000 reopens a single root. An SAE header can skip that height.
// Keep the execution clock and block identity here, never state changes.
#[derive(Clone, Copy)]
pub(super) struct Head {
    pub block: Block,
    pub clock: Option<[u64; 5]>,
}

impl Head {
    pub(super) fn write(&self, file: &mut File) -> Result<()> {
        let mut b = [0; RECORD];
        b[..4].copy_from_slice(if self.clock.is_some() { b"FWH1" } else { b"FWH0" });
        b[4..12].copy_from_slice(&self.block.height.to_le_bytes());
        b[12..44].copy_from_slice(&self.block.hash);
        b[44..76].copy_from_slice(&self.block.root);
        b[76..84].copy_from_slice(&self.block.delta_len.to_le_bytes());
        for (dst, x) in b[84..124].chunks_exact_mut(8).zip(self.clock.unwrap_or_default()) {
            dst.copy_from_slice(&x.to_le_bytes());
        }
        let crc = crc32c::crc32c(&b[..124]);
        b[124..].copy_from_slice(&crc.to_le_bytes());
        file.write_all(&b)?;
        Ok(())
    }

    fn read(file: &File, pos: u64) -> Result<Self> {
        let mut b = [0; RECORD];
        file.read_exact_at(&mut b, pos)?;
        let number = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        if b[124..] != crc32c::crc32c(&b[..124]).to_le_bytes() {
            return corrupt(format!("invalid Firewood checkpoint checksum at {pos}"));
        }
        let clock = match &b[..4] {
            b"FWH0" => None,
            b"FWH1" => Some(std::array::from_fn(|i| number(84 + 8 * i))),
            _ => return corrupt("unknown Firewood checkpoint format"),
        };
        let block = Block {
            height: number(4),
            hash: b[12..44].try_into().unwrap(),
            root: b[44..76].try_into().unwrap(),
            delta_len: number(76),
        };
        Ok(Self { block, clock })
    }
}

pub(super) fn recover(dir: &Path, seed: Block, disk: H256) -> Result<VecDeque<Head>> {
    let path = dir.join(HEADS);
    if !path.try_exists()? {
        if disk != seed.root {
            return Err(Error::RootMismatch {
                what: "Firewood checkpoint".into(),
                want: seed.root,
                got: disk,
            });
        }
        if dir.join("code.delta").try_exists()? && fs::metadata(dir.join("code.delta"))?.len() != 0 {
            return corrupt("code.delta without Firewood checkpoint");
        }
        return Ok(VecDeque::from([Head {
            block: seed,
            clock: None,
        }]));
    }
    let file = File::open(path)?;
    let records = file.metadata()?.len() / RECORD as u64;
    let mut heads = VecDeque::new();
    let mut later: Option<Block> = None;
    // The last partial record cannot have been committed. Equal roots can
    // safely resume at their latest occurrence: its side data is already synced.
    for i in (0..records).rev() {
        let head = Head::read(&file, i * RECORD as u64)?;
        let b = head.block;
        if b.height < seed.height
            || (b.height == seed.height && b != seed)
            || later.is_some_and(|l| b.height.checked_add(1) != Some(l.height) || b.delta_len > l.delta_len)
        {
            return corrupt("inconsistent Firewood checkpoints");
        }
        later = Some(b);
        if b.root == disk || !heads.is_empty() {
            heads.push_front(head);
            if heads.len() == super::REVISIONS {
                break;
            }
        }
    }
    if heads.is_empty() {
        return corrupt("no Firewood checkpoint for persisted root");
    }
    Ok(heads)
}

// Keep recent roots for delayed settlement checks. Truncate ahead-of-root
// metadata before allowing a new branch of the execution to append.
pub(super) fn replace(dir: &Path, heads: &VecDeque<Head>) -> Result<File> {
    let tmp = dir.join("firewood.heads.tmp");
    if tmp.try_exists()? {
        fs::remove_file(&tmp)?;
    }
    let mut file = File::create_new(&tmp)?;
    for head in heads {
        head.write(&mut file)?;
    }
    file.sync_all()?;
    fs::rename(tmp, dir.join(HEADS))?;
    File::open(dir)?.sync_all()?;
    Ok(file)
}
