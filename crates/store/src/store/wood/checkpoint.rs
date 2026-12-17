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
        // The shared Go seed only names the block. Its later SAE header binds the root.
        if height == 103_134_336 && !json["root"].is_string() {
            if hash != hex32("b4715534329829722531d186ccdb9d433e03a2d2e8bd62dfde14950b0437ef25") {
                return corrupt("incorrect mainnet Firewood checkpoint hash");
            }
            let root = hex32("adccede02db97b27e9455aa9425569c0193e4e479e8aae8784552654d5fb8c1e");
            return Ok(Self { block: Block { height, hash, root }, network_id: 1, code_bytes: 3_198_990_297 });
        }
        let network_id = match json["network_id"].as_u64() {
            Some(id @ (1 | 5)) => id,
            _ => return corrupt("checkpoint.json needs network_id 1 or 5"),
        };
        let root = self::hash(&json["root"])?;
        let code_bytes = json["code_bytes"].as_u64().ok_or_else(|| Error::Corrupt("checkpoint.json needs code_bytes".into()))?;
        Ok(Self { network_id, block: Block { height, hash, root }, code_bytes })
    }
}

impl Block {
    // A sealed section can leave the database only after this cursor replaces its predecessor.
    pub(super) fn save(self, dir: &Path) -> Result<()> {
        let mut b = self.height.to_le_bytes().to_vec();
        b.extend(self.hash);
        b.extend(self.root);
        b.extend(crc32c::crc32c(&b).to_le_bytes());
        let tmp = dir.join("firewood.anchor.tmp");
        fs::write(&tmp, b)?;
        File::open(&tmp)?.sync_all()?;
        fs::rename(tmp, dir.join(ANCHOR))?;
        wal::sync_dir(dir)
    }

    pub(super) fn load(dir: &Path) -> Result<Option<Self>> {
        let b = match fs::read(dir.join(ANCHOR)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            b => b?,
        };
        if b.len() != 76 || b[72..] != crc32c::crc32c(&b[..72]).to_le_bytes() {
            return corrupt("Firewood recovery anchor");
        }
        Ok(Some(Self {
            height: u64::from_le_bytes(b[..8].try_into().unwrap()),
            hash: b[8..40].try_into().unwrap(),
            root: b[40..72].try_into().unwrap(),
        }))
    }
}
