mod scan;
mod wood;

use crate::{Account, Address, Error, Result, H256};
use std::{
    collections::VecDeque,
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
};
pub use wood::{Finalized, View};
use wood::{Seed, Wood};

#[derive(Clone, Debug)]
pub struct Config {
    pub dir: PathBuf,
    pub network_id: u64,
    pub archive: bool,
    pub firewood_dir: PathBuf,
}

impl Config {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            firewood_dir: dir.join("firewood"),
            dir,
            network_id: 1,
            archive: false,
        }
    }

    pub fn is_firewood_dir(dir: &Path) -> Result<bool> {
        Ok(dir.join("checkpoint.json").try_exists()?)
    }

    pub fn existing(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        let network_id = Seed::read(&dir)?.network_id;
        Ok(Self {
            network_id,
            ..Self::new(dir)
        })
    }

    pub fn with_firewood_dir(mut self, path: Option<&Path>) -> Result<Self> {
        if let Some(path) = path {
            if path.as_os_str().is_empty() || path.is_symlink() {
                return Err(Error::Invalid(
                    "expected a private Firewood directory".into(),
                ));
            }
            if self.firewood_dir.join("firewood.db").try_exists()?
                && self.firewood_dir.canonicalize()? != path.canonicalize()?
            {
                return Err(Error::Invalid(
                    "both private and default Firewood paths supplied".into(),
                ));
            }
            self.firewood_dir = path.to_owned();
        }
        Ok(self)
    }
}

pub struct Store {
    cfg: Config,
    pub(crate) fw: Wood,
    pub(crate) height: u64,
    block_hash: H256,
    base_height: u64,
    roots: VecDeque<(u64, H256)>,
}

impl Store {
    pub fn open(cfg: Config) -> Result<Self> {
        if cfg.dir.join("MANIFEST").try_exists()? {
            return Err(Error::Invalid(
                "legacy flat directory, expected private Firewood checkpoint".into(),
            ));
        }
        Self::open_firewood(cfg)
    }

    pub fn is_firewood(&self) -> bool {
        true
    }
    pub fn config(&self) -> &Config {
        &self.cfg
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn block_hash(&self) -> H256 {
        self.block_hash
    }
    pub fn base_height(&self) -> u64 {
        self.base_height
    }
    pub fn root(&self) -> H256 {
        self.roots.back().unwrap().1
    }

    pub fn root_at(&self, h: u64) -> Option<H256> {
        let i = h.checked_sub(self.roots.front()?.0)?;
        self.roots.get(usize::try_from(i).ok()?).map(|x| x.1)
    }

    pub fn account(&self, addr: &Address) -> Result<Option<Account>> {
        self.at(None).account(addr)
    }
    pub fn storage(&self, addr: &Address, slot: &H256) -> Result<H256> {
        self.at(None).storage(addr, slot)
    }
    pub fn code(&self, h: &H256) -> Result<Option<Arc<[u8]>>> {
        self.at(None).code(h)
    }

    pub fn close(self) -> Result<()> {
        self.close_locked().map(drop)
    }

    /// A stopped publisher holds this handle while hashing the committed files.
    pub fn close_locked(self) -> Result<Arc<File>> {
        let file = File::open(self.cfg.firewood_dir.join("firewood.db"))?;
        self.fw.close(&file)
    }
}
