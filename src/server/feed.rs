//! Connecting and advancing the finalized cut share one lock. No socket writes under it.
use super::socket::Client;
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
    hash: H256,
    parent: H256,
    bytes: Arc<[u8]>,
    verified: bool,
}

#[derive(Default)]
pub(super) struct Feed {
    clients: Vec<Weak<Client>>,
    head: Option<Head>,
    // Only the executor's outstanding proposals, in parent-first order.
    pending: Vec<Candidate>,
    schedule: Option<Arc<[u8]>>,
}

impl Feed {
    pub fn connect(&mut self, client: &Arc<Client>) {
        if let Some(head) = &self.head {
            client.offer(head.frame().finish().into());
            for block in self.pending.iter().filter(|b| b.verified) {
                client.offer(block.bytes.clone());
            }
            if let Some(schedule) = &self.schedule {
                client.offer(schedule.clone());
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
        self.push(head.frame());
        self.head = Some(head);
        if let Some(schedule) = self.schedule.clone() {
            self.broadcast(schedule);
        }
        Ok(())
    }

    pub fn schedule(&mut self, forecast: &Forecast) {
        let bytes: Arc<[u8]> = Frame::forecast(forecast).finish().into();
        if self.schedule.as_deref() == Some(&*bytes) {
            return;
        }
        self.schedule = Some(bytes.clone());
        if self.head.is_some() {
            self.broadcast(bytes);
        }
    }

    pub fn unavailable(&mut self) {
        if self.schedule.take().is_some() && self.head.is_some() {
            self.push(Frame::new(wire::TURN, 0));
        }
    }

    pub fn executed(&mut self, item: &Executed) {
        self.pending.push(Candidate {
            hash: item.block.hash.0,
            parent: item.block.parent.0,
            bytes: Frame::executed(item).finish().into(),
            verified: false,
        });
    }

    // A second valid wrapper can identify the same execution.
    pub fn verified(&mut self, hash: H256) {
        if let Some(p) = self
            .pending
            .iter_mut()
            .find(|p| p.hash == hash && !p.verified)
        {
            p.verified = true;
            let bytes = p.bytes.clone();
            self.broadcast(bytes);
        }
    }

    pub fn finalized(&mut self, item: &Executed) -> Result<()> {
        let b = &item.block;
        let head = self
            .head
            .as_mut()
            .context("missing bootstrap before finalization")?;
        head.advance(&b.block.header, b.hash.0, item.clock)?;
        if b.backfill {
            if !self.clients.is_empty() {
                self.push(Frame::executed(item));
            }
        } else {
            ensure!(
                self.pending
                    .iter()
                    .any(|p| p.hash == b.hash.0 && p.verified),
                "finalized unknown proposal"
            );
            let mut live = HashSet::from([b.hash.0]);
            self.pending
                .retain(|p| live.contains(&p.parent) && live.insert(p.hash));
        }
        if !self.clients.is_empty() {
            let mut f = Frame::new(wire::FINALIZED, 0);
            f.bytes(&b.hash.0);
            self.push(f);
        }
        Ok(())
    }
}
