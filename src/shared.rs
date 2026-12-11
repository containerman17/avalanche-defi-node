//! The node's state for readers beside the node loop: the store under the loop's RwLock
//! (`node::run::run` takes the write lock only to apply a block or settle), the tip the
//! run hook publishes after every block, and the recent block hashes (BLOCKHASH).

pub use node::run::Tip;
use alloy_primitives::B256;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};
use store::Store;

pub struct Shared {
    pub store: RwLock<Store>,
    pub tip: Mutex<Option<Tip>>,
    /// recent block hashes by height: the node loop's seed window at start
    /// (`LCfg::seed_hashes`), then every published tip; at most 512 kept
    pub hashes: Arc<Mutex<BTreeMap<u64, B256>>>,
}

impl Shared {
    pub fn new(store: Store) -> Arc<Shared> {
        Arc::new(Shared { store: RwLock::new(store), tip: Mutex::new(None), hashes: Arc::new(Mutex::new(BTreeMap::new())) })
    }

    pub fn tip(&self) -> Option<Tip> {
        self.tip.lock().unwrap().clone()
    }

    /// The run hook's part: publish the tip (called with the store read-locked by the loop).
    pub fn publish(&self, tip: &Tip) {
        let mut h = self.hashes.lock().unwrap();
        h.insert(tip.height, tip.hash);
        while h.len() > 512 {
            h.pop_first();
        }
        drop(h);
        *self.tip.lock().unwrap() = Some(tip.clone());
    }
}
