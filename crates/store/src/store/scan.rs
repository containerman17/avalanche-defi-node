use super::Store;
use crate::{Result, H256};

impl Store {
    pub fn for_each_slot(&self, prefix: &[u8], mut visit: impl FnMut(&H256, &H256, &H256)) -> Result<()> {
        self.finalized().latest().for_each_slot(prefix, |a, k, v| {
            visit(a, k, v);
            Ok(())
        })
    }

    pub fn for_each_code_hash(&self, mut visit: impl FnMut(&H256)) -> Result<()> {
        self.finalized().latest().for_each_code_hash(|h| {
            visit(h);
            Ok(())
        })
    }
}
