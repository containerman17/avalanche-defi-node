use crate::{corrupt, hex32, wal, Error, Result, H256};
use serde_json::Value;
use std::fs::{self, File};
use std::path::Path;

const ANCHOR: &str = "firewood.anchor";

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
    ::hex::decode_to_slice(s.strip_prefix("0x").unwrap_or(s), &mut bytes).map_err(|_| Error::Corrupt("checkpoint.json hash".into()))?;
    Ok(bytes)
}

impl Seed {
    pub(in crate::store) fn read(dir: &Path) -> Result<Self> {
        let json: Value =
            serde_json::from_slice(&fs::read(dir.join("checkpoint.json"))?).map_err(|e| Error::Corrupt(format!("checkpoint.json: {e}")))?;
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
            {
                return corrupt("incorrect mainnet Firewood checkpoint");
            }
            let bytes = match json.get("code_bytes") {
                Some(v) => v.as_u64().ok_or_else(|| Error::Corrupt("checkpoint.json code_bytes".into()))?,
                None => 3_198_990_297,
            };
            (1, root, bytes)
        } else {
            let network = match json["network_id"].as_u64() {
                Some(id @ (1 | 5)) => id,
                _ => return corrupt("checkpoint.json needs network_id 1 or 5"),
            };
            let bytes = json["code_bytes"].as_u64().ok_or_else(|| Error::Corrupt("checkpoint.json needs code_bytes".into()))?;
            (network, self::hash(&json["root"])?, bytes)
        };
        Ok(Self { network_id, block: Block { height, hash, root, delta_len: 0 }, code_bytes })
    }
}

impl Block {
    // A sealed section can leave the database only after this cursor replaces its predecessor.
    pub(super) fn save(self, dir: &Path) -> Result<()> {
        let mut b = self.height.to_le_bytes().to_vec();
        b.extend(self.hash);
        b.extend(self.root);
        b.extend(self.delta_len.to_le_bytes());
        b.extend(crc32c::crc32c(&b).to_le_bytes());
        let tmp = dir.join("firewood.anchor.tmp");
        fs::write(&tmp, b)?;
        File::open(&tmp)?.sync_all()?;
        fs::rename(tmp, dir.join(ANCHOR))?;
        wal::sync_dir(dir)
    }

    pub(super) fn load(dir: &Path, seed_height: u64) -> Result<Option<Self>> {
        let b = match fs::read(dir.join(ANCHOR)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            b => b?,
        };
        if !matches!(b.len(), 76 | 84) || b[b.len() - 4..] != crc32c::crc32c(&b[..b.len() - 4]).to_le_bytes() {
            return corrupt("Firewood recovery anchor");
        }
        let height = u64::from_le_bytes(b[..8].try_into().unwrap());
        Ok(Some(Self {
            height,
            hash: b[8..40].try_into().unwrap(),
            root: b[40..72].try_into().unwrap(),
            delta_len: if b.len() == 84 {
                u64::from_le_bytes(b[72..80].try_into().unwrap())
            } else if height > seed_height {
                // Initial anchors had no bytecode offset. Retain the sealed legacy prefix.
                fs::metadata(dir.join("code.delta"))?.len()
            } else {
                0
            },
        }))
    }
}
