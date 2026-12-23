//! Connecting and advancing the finalized cut share one lock. No socket writes under it.
use super::{
    socket::Client,
    template::{Entry, Preferred},
};
use crate::wire::{self, Frame};
use anyhow::{ensure, Context, Result};
use follower::Forecast;
use node::layers::Executed;
use sae::{gastime::GasTime, header::CHeader};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    sync::{Arc, Weak},
};
use store::{View, H256};

struct Head {
    hash: H256,
    header: CHeader,
    clock: GasTime,
    previous: VecDeque<H256>,
}

impl Head {
    fn frame(&self) -> Frame {
        let mut f = Frame::new(wire::HEAD, 0);
        f.clock(self.clock);
        f.blob(&self.header.encode());
        // The header already carries H-1. Supply the rest of the BLOCKHASH window.
        for hash in &self.previous {
            f.bytes(hash);
        }
        f
    }

    fn advance(&mut self, header: &CHeader, hash: H256, clock: GasTime) -> Result<()> {
        ensure!(
            header.parent_hash.0 == self.hash
                && Some(header.number) == self.header.number.checked_add(1),
            "non-contiguous finalization"
        );
        if self.header.number > 0 {
            self.previous.push_front(self.header.parent_hash.0);
            self.previous.truncate(255);
        }
        self.hash = hash;
        self.header = header.clone();
        self.clock = clock;
        Ok(())
    }
}

struct Candidate {
    entry: Arc<Entry>,
    bytes: Arc<[u8]>,
    verified: bool,
}

struct Turn {
    preferred: Arc<Preferred>,
    bytes: Arc<[u8]>,
}

#[derive(Default)]
pub(super) struct Feed {
    clients: Vec<Weak<Client>>,
    head: Option<Head>,
    // Only the executor's outstanding proposals, in parent-first order.
    pending: Vec<Candidate>,
    schedule: Option<Turn>,
    settled_window: VecDeque<Arc<Entry>>,
}

impl Feed {
    pub fn connect(&mut self, client: &Arc<Client>) {
        if let Some(head) = &self.head {
            client.offer(head.frame().finish().into());
            for block in self.pending.iter().filter(|b| b.verified) {
                client.offer(block.bytes.clone());
            }
            if let Some(schedule) = &self.schedule {
                client.offer(schedule.bytes.clone());
            }
        }
        self.clients.retain(|w| w.strong_count() != 0);
        self.clients.push(Arc::downgrade(client));
    }

    pub fn push(&mut self, f: Frame) {
        self.broadcast(f.finish().into());
    }

    fn broadcast(&mut self, bytes: Arc<[u8]>) {
        self.clients
            .retain(|w| w.upgrade().is_some_and(|c| c.offer(bytes.clone())));
    }

    pub fn reset(&mut self) {
        if self.pending.is_empty() && self.schedule.is_none() {
            return;
        }
        self.pending.clear();
        self.schedule = None;
        for c in self.clients.drain(..).filter_map(|w| w.upgrade()) {
            c.stop();
        }
    }

    pub fn seed(
        &mut self,
        view: &View,
        headers: &BTreeMap<u64, CHeader>,
        clock: GasTime,
    ) -> Result<()> {
        let height = view.height();
        let header = headers.get(&height).context("missing head")?;
        ensure!(header.hash().0 == view.block_hash(), "head hash mismatch");
        if let Some(head) = self.head.as_ref() {
            ensure!(head.hash == view.block_hash(), "unexpected head change");
            return Ok(());
        }
        let mut previous = VecDeque::with_capacity(256);
        for back in 1..height.min(256) {
            let child = headers
                .get(&(height - back))
                .context("incomplete BLOCKHASH window")?;
            previous.push_back(child.parent_hash.0);
        }
        let head = Head {
            hash: view.block_hash(),
            header: header.clone(),
            clock,
            previous,
        };
        // The anchor has no receipts. It can be the lower, excluded endpoint only.
        self.settled_window.push_back(Entry::new(
            header,
            head.hash,
            view.root(),
            clock,
            Arc::default(),
        ));
        self.push(head.frame());
        self.head = Some(head);
        if let Some(schedule) = &self.schedule {
            self.broadcast(schedule.bytes.clone());
        }
        Ok(())
    }

    pub fn schedule(&mut self, forecast: &Forecast) {
        let bytes: Arc<[u8]> = Frame::forecast(forecast).finish().into();
        if self.schedule.as_ref().is_some_and(|s| s.bytes == bytes) {
            return;
        }
        let preferred = Preferred {
            inner: forecast.head.hash,
            outer: forecast.head.id,
            child_p_height: forecast.child_p_height,
        };
        // Time-only updates shouldn't invalidate a request in flight.
        let preferred = match &self.schedule {
            Some(s) if *s.preferred == preferred => s.preferred.clone(),
            _ => Arc::new(preferred),
        };
        self.schedule = Some(Turn {
            preferred,
            bytes: bytes.clone(),
        });
        if self.head.is_some() {
            self.broadcast(bytes);
        }
    }

    pub fn branch(&self, outer: H256) -> Result<Option<(Arc<Preferred>, Vec<Arc<Entry>>)>> {
        let Some(Turn { preferred, .. }) = &self.schedule else {
            return Ok(None);
        };
        ensure!(preferred.outer == outer, "preference changed");
        let Some(head) = &self.head else {
            return Ok(None);
        };
        let mut hash = preferred.inner;
        let mut path = Vec::new();
        while hash != head.hash {
            let Some(candidate) = self
                .pending
                .iter()
                .find(|p| p.entry.hash == hash && p.verified)
            else {
                return Ok(None);
            };
            hash = candidate.entry.parent;
            path.push(candidate.entry.clone());
        }
        let settled = path
            .first()
            .map_or_else(|| sae::settle::last_settled(&head.header), |b| b.settled);
        path.retain(|b| b.height >= settled);
        path.extend(
            self.settled_window
                .iter()
                .rev()
                .take_while(|b| b.height >= settled)
                .cloned(),
        );
        if path.last().is_none_or(|b| b.height != settled) {
            return Ok(None);
        }
        path.reverse();
        Ok(Some((preferred.clone(), path)))
    }

    pub fn still_preferred(&self, selected: &Arc<Preferred>) -> bool {
        self.schedule
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(&s.preferred, selected))
            && (self.head.as_ref().is_some_and(|h| h.hash == selected.inner)
                || self
                    .pending
                    .iter()
                    .any(|p| p.verified && p.entry.hash == selected.inner))
    }

    pub fn unavailable(&mut self) {
        if self.schedule.take().is_some() && self.head.is_some() {
            self.push(Frame::new(wire::TURN, 0));
        }
    }

    pub fn executed(&mut self, item: &Executed) {
        let root = item.proposal_root().expect("live proposal");
        self.pending.push(Candidate {
            entry: Entry::new(
                &item.block.block.header,
                item.block.hash.0,
                root,
                item.clock,
                item.receipts.clone(),
            ),
            bytes: Frame::executed(item, root).finish().into(),
            verified: false,
        });
    }

    // A second valid wrapper can identify the same execution.
    pub fn verified(&mut self, hash: H256) {
        if let Some(p) = self
            .pending
            .iter_mut()
            .find(|p| p.entry.hash == hash && !p.verified)
        {
            p.verified = true;
            let bytes = p.bytes.clone();
            self.broadcast(bytes);
        }
    }

    pub fn finalized(&mut self, item: &Executed, root: H256) -> Result<()> {
        let b = &item.block;
        let head = self
            .head
            .as_mut()
            .context("missing bootstrap before finalization")?;
        head.advance(&b.block.header, b.hash.0, item.clock)?;
        let entry = if b.backfill {
            if !self.clients.is_empty() {
                self.push(Frame::executed(item, root));
            }
            Entry::new(
                &b.block.header,
                b.hash.0,
                root,
                item.clock,
                item.receipts.clone(),
            )
        } else {
            let entry = self
                .pending
                .iter()
                .find(|p| p.entry.hash == b.hash.0 && p.verified)
                .context("finalized unknown proposal")?
                .entry
                .clone();
            ensure!(entry.root == root, "finalized proposal root changed");
            let mut live = HashSet::from([b.hash.0]);
            self.pending
                .retain(|p| live.contains(&p.entry.parent) && live.insert(p.entry.hash));
            entry
        };
        while self
            .settled_window
            .front()
            .is_some_and(|b| b.height < entry.settled)
        {
            self.settled_window.pop_front();
        }
        self.settled_window.push_back(entry);
        if !self.clients.is_empty() {
            self.push(Frame::finalized(item));
        }
        Ok(())
    }
}
