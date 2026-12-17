//! Boot scans over final state. No dependency on flat file offsets or speculative layers.
use super::Store;
use crate::overlay::AcctState;
use crate::{Error, Result, H256};

impl Store {
    /// Visit nonzero storage by hashed owner prefix. An empty prefix covers the whole state,
    /// a 32-byte prefix selects one contract. Order is unspecified. Parallel callers may
    /// partition the key space by prefix under one read guard.
    pub fn for_each_slot(&self, prefix: &[u8], mut visit: impl FnMut(&H256, &H256, &H256)) -> Result<()> {
        if prefix.len() > 32 {
            return Err(Error::Invalid("owner prefix exceeds 32 bytes".into()));
        }
        if let Some(fw) = self.wood() {
            return fw.for_each_slot(prefix, visit);
        }
        // A concurrent fold can punch the base while its cursor is in a frame.
        if self.frozen.is_some() {
            return Err(Error::Invalid("cannot scan flat storage during a fold".into()));
        }
        let mut first = [0; 32];
        first[..prefix.len()].copy_from_slice(prefix);
        let mut slots = self.base().slot_cursor_at(&first, &[0; 32])?;
        while let Some(&(owner, _, _)) = slots.peek()? {
            if !owner.starts_with(prefix) {
                break;
            }
            let entry = self.live.accts.get(&owner);
            while let Some((a, k, v)) = slots.peek()?.filter(|r| r.0 == owner) {
                if !entry.is_some_and(|e| e.wiped || e.state == AcctState::Deleted || e.slots.contains_key(k)) {
                    visit(a, k, v);
                }
                slots.advance();
            }
        }
        for (owner, entry) in self.live.accts.range(first..) {
            if !owner.starts_with(prefix) {
                break;
            }
            if entry.state != AcctState::Deleted {
                for (key, value) in &entry.slots {
                    if *value != [0; 32] {
                        visit(owner, key, value);
                    }
                }
            }
        }
        Ok(())
    }

    /// Visit each known bytecode hash once, including retained code from deleted accounts.
    pub fn for_each_code_hash(&self, mut visit: impl FnMut(&H256)) -> Result<()> {
        if let Some(fw) = self.wood() {
            fw.code_hashes().for_each(visit);
            return Ok(());
        }
        if self.frozen.is_some() {
            return Err(Error::Invalid("cannot scan flat code during a fold".into()));
        }
        let base = self.base();
        for i in 0..base.h.n_codes {
            let (hash, _) = base.code_at(i)?;
            if !self.live.codes.contains_key(&hash) {
                visit(&hash);
            }
        }
        self.live.codes.keys().for_each(visit);
        Ok(())
    }
}
