use crate::types::*;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcctState {
    /// fields from below (only storage changed)
    Untouched,
    Set(Account),
    Deleted,
}

#[derive(Clone, Debug)]
pub struct OvAcct {
    pub state: AcctState,
    /// storage below this layer is gone (self-destruct, or re-creation)
    pub wiped: bool,
    /// zero value = deleted slot
    pub slots: BTreeMap<H256, H256>,
    /// storage root and key count as of this layer's last block (None: not computed here)
    pub sroot: Option<(H256, u64)>,
}

impl Default for OvAcct {
    fn default() -> Self {
        OvAcct {
            state: AcctState::Untouched,
            wiped: false,
            slots: BTreeMap::new(),
            sroot: None,
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct Overlay {
    pub accts: BTreeMap<H256, OvAcct>,
    pub codes: HashMap<H256, Arc<[u8]>>,
}
