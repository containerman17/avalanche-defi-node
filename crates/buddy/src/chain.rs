//! The block window: merges the `blocks` and `accepted` subscriptions into
//! one linked, gap-free chain of final blocks.
//!
//! - A block is final when its hash is known as accepted (an `accepted`
//!   message, or a block frame with status "accepted") AND its parent is the
//!   previous final block. Finals come out in height order without gaps.
//! - A seen block that loses (another block at its height becomes final) is
//!   dropped and reported as lost, and so is every seen block built on it.
//! - Hard errors: a final block whose parent is not the previous final, two
//!   different accepted hashes for one height, or an accepted hash below the
//!   tip that differs from the final one.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use alloy_primitives::B256;
use anyhow::{bail, Result};

use crate::proto::{Blk, Status};

pub enum Ev {
    /// A new verified block (first time this hash arrives).
    Block(Arc<Blk>),
    /// The next final block (height = previous final + 1).
    Final(Arc<Blk>),
    /// A seen block that lost.
    Lost { height: u64, hash: B256 },
}

#[derive(Default, Debug, Clone)]
pub struct Counts {
    pub blocks: u64,
    pub seen: u64,
    pub accepted_frames: u64,
    pub backfill: u64,
    pub finals: u64,
    pub lost: u64,
    pub dup: u64,
    /// Seen blocks whose parent was not in the window when they arrived.
    pub unlinked: u64,
    pub accepted_msgs: u64,
}

#[derive(Default)]
pub struct Chain {
    /// Last final block (height, hash); hash None = the virtual parent of `from`.
    tip: Option<(u64, Option<B256>)>,
    by_hash: HashMap<B256, Arc<Blk>>,
    by_height: BTreeMap<u64, Vec<B256>>,
    /// Accepted hashes above the tip whose block or parent is not final yet.
    acc: BTreeMap<u64, B256>,
    /// Final hashes of the last heights (duplicate and conflict checks).
    finals: BTreeMap<u64, B256>,
    pub n: Counts,
}

const KEEP: u64 = 4096;

impl Chain {
    /// `from`: the first height that must come out as final (a backfill
    /// start); None = start at the first accepted block that arrives.
    pub fn new(from: Option<u64>) -> Chain {
        Chain { tip: from.map(|f| (f.saturating_sub(1), None)), ..Default::default() }
    }

    pub fn tip(&self) -> Option<(u64, Option<B256>)> {
        self.tip
    }

    /// The height a (re)subscription should backfill from.
    pub fn resume_from(&self) -> Option<u64> {
        self.tip.map(|(h, _)| h + 1)
    }

    /// Accepted hashes waiting for their block (or for an older final).
    pub fn waiting(&self) -> usize {
        self.acc.len()
    }

    pub fn window(&self) -> usize {
        self.by_hash.len()
    }

    pub fn on_block(&mut self, b: Blk, out: &mut Vec<Ev>) -> Result<()> {
        self.n.blocks += 1;
        if b.backfill {
            self.n.backfill += 1;
        }
        match b.status {
            Status::Seen => self.n.seen += 1,
            Status::Accepted => self.n.accepted_frames += 1,
        }
        if let Some((th, _)) = self.tip {
            if b.height <= th {
                if let Some(f) = self.finals.get(&b.height) {
                    if *f != b.hash && b.status == Status::Accepted {
                        bail!("block {} {} sent as accepted, but {f} is final at that height", b.height, b.hash);
                    }
                }
                self.n.dup += 1;
                return Ok(());
            }
        }
        if self.by_hash.contains_key(&b.hash) {
            self.n.dup += 1;
            if b.status == Status::Accepted {
                self.accept(b.height, b.hash)?;
                self.advance(out)?;
            }
            return Ok(());
        }
        let linked = match self.tip {
            Some((th, Some(h))) => (th + 1 == b.height && h == b.parent) || self.by_hash.contains_key(&b.parent),
            Some((_, None)) | None => true,
        };
        if !linked && b.status == Status::Seen {
            self.n.unlinked += 1;
        }
        let (h, hash, acc) = (b.height, b.hash, b.status == Status::Accepted);
        let b = Arc::new(b);
        self.by_hash.insert(hash, b.clone());
        self.by_height.entry(h).or_default().push(hash);
        out.push(Ev::Block(b));
        if acc {
            self.accept(h, hash)?;
        }
        self.advance(out)
    }

    pub fn on_accepted(&mut self, height: u64, hash: B256, out: &mut Vec<Ev>) -> Result<()> {
        self.n.accepted_msgs += 1;
        self.accept(height, hash)?;
        self.advance(out)
    }

    fn accept(&mut self, height: u64, hash: B256) -> Result<()> {
        if let Some((th, _)) = self.tip {
            if height <= th {
                match self.finals.get(&height) {
                    Some(f) if *f != hash => bail!("accepted {height} {hash}, but {f} is final at that height"),
                    _ => return Ok(()),
                }
            }
        }
        match self.acc.insert(height, hash) {
            Some(o) if o != hash => bail!("two accepted hashes at {height}: {o} and {hash}"),
            _ => Ok(()),
        }
    }

    fn advance(&mut self, out: &mut Vec<Ev>) -> Result<()> {
        loop {
            let next = match self.tip {
                Some((th, _)) => th + 1,
                // no start given: anchor at the lowest accepted height whose block is here
                None => match self.acc.iter().find(|(_, h)| self.by_hash.contains_key(*h)) {
                    Some((n, _)) => *n,
                    None => return Ok(()),
                },
            };
            let Some(&hash) = self.acc.get(&next) else { return Ok(()) };
            let Some(b) = self.by_hash.get(&hash).cloned() else { return Ok(()) };
            if let Some((_, Some(p))) = self.tip {
                if b.parent != p {
                    bail!("final block {next} {hash} has parent {}, previous final is {p}", b.parent);
                }
            }
            if self.tip.is_none() {
                self.acc = self.acc.split_off(&next);
            }
            self.acc.remove(&next);
            self.tip = Some((next, Some(hash)));
            self.finals.insert(next, hash);
            self.n.finals += 1;
            out.push(Ev::Final(b));
            // siblings lose, and every block that builds on a loser
            let mut dead: Vec<B256> = self.by_height.get(&next).into_iter().flatten().filter(|h| **h != hash).copied().collect();
            let mut hh = next;
            while !dead.is_empty() {
                for d in &dead {
                    self.by_hash.remove(d);
                    self.n.lost += 1;
                    out.push(Ev::Lost { height: hh, hash: *d });
                }
                hh += 1;
                let kids: Vec<B256> = self.by_height.get(&hh).into_iter().flatten().filter(|h| self.by_hash.get(*h).is_some_and(|b| dead.contains(&b.parent))).copied().collect();
                if let Some(v) = self.by_height.get_mut(&hh) {
                    v.retain(|h| !kids.contains(h));
                }
                dead = kids;
            }
            // prune: keep the final tip block (parent of the next), drop the rest below
            while let Some((&h, _)) = self.by_height.first_key_value() {
                if h >= next {
                    break;
                }
                for x in self.by_height.pop_first().unwrap().1 {
                    self.by_hash.remove(&x);
                }
            }
            if let Some(v) = self.by_height.get_mut(&next) {
                v.retain(|h| *h == hash);
            }
            while self.finals.len() as u64 > KEEP {
                self.finals.pop_first();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sae::header::{CBlock, CHeader};

    fn blk(height: u64, id: u8, parent: u8, status: Status) -> Blk {
        let hash = B256::repeat_byte(id);
        Blk {
            height,
            hash,
            parent: B256::repeat_byte(parent),
            raw: vec![],
            block: CBlock { header: CHeader::default(), hash, txs: vec![], version: 0, ext_data: Default::default() },
            status,
            backfill: false,
            recv_ns: 0,
            send_ns: 0,
            rx_wall: 0,
            rx_mono: 0,
            parse_ns: 0,
            decode_ns: 0,
        }
    }

    #[test]
    fn loser_and_its_children_are_lost() {
        // 10 (id 1) final; at 11 two seen blocks 2 and 3; 12 (id 4) builds on 3, 13 (id 5) on 4,
        // 12 (id 6) on 2. Then 11 = 2 is accepted: 3, 4, 5 are lost, 6 stays.
        let mut c = Chain::new(Some(10));
        let mut out = vec![];
        c.on_block(blk(10, 1, 0, Status::Accepted), &mut out).unwrap();
        for (h, id, p) in [(11, 2, 1), (11, 3, 1), (12, 4, 3), (13, 5, 4), (12, 6, 2)] {
            c.on_block(blk(h, id, p, Status::Seen), &mut out).unwrap();
        }
        assert_eq!(c.n.unlinked, 0);
        out.clear();
        c.on_accepted(11, B256::repeat_byte(2), &mut out).unwrap();
        let lost: Vec<(u64, u8)> = out.iter().filter_map(|e| if let Ev::Lost { height, hash } = e { Some((*height, hash.0[0])) } else { None }).collect();
        assert_eq!(lost, vec![(11, 3), (12, 4), (13, 5)]);
        out.clear();
        c.on_accepted(12, B256::repeat_byte(6), &mut out).unwrap();
        assert!(matches!(out.as_slice(), [Ev::Final(b)] if b.height == 12));
        assert_eq!(c.window(), 1);
        // a late duplicate of a final is ignored, a conflicting accepted hash is an error
        c.on_block(blk(11, 2, 1, Status::Accepted), &mut out).unwrap();
        assert!(c.on_accepted(12, B256::repeat_byte(4), &mut out).is_err());
        assert!(c.on_accepted(14, B256::repeat_byte(8), &mut out).is_ok());
        assert!(c.on_accepted(14, B256::repeat_byte(9), &mut out).is_err());
    }

    #[test]
    fn unlinked_seen_is_counted() {
        let mut c = Chain::new(Some(10));
        let mut out = vec![];
        c.on_block(blk(10, 1, 0, Status::Accepted), &mut out).unwrap();
        c.on_block(blk(12, 7, 9, Status::Seen), &mut out).unwrap();
        assert_eq!(c.n.unlinked, 1);
    }
}
