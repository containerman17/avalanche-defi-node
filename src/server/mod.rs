//! One state reader for binary queries and historical execution. It never
//! holds the commit lock. The follower and the executor share only event data.
mod socket;
use crate::wire::{self, Frame};
use anyhow::{ensure, Context, Result};
use follower::{ArchiveMeta, BlockInfo, Forecast, Observer};
use history::{Change, History};
use node::{
    layers::{Events, Executed},
    writes::Delta,
};
pub use socket::Listener;
use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, Mutex},
};
use store::{AcctChange, Finalized, View, H256};

#[derive(Clone)]
pub struct State {
    pub views: Finalized,
    pub archive: Option<History>,
}

pub struct Pinned {
    pub height: u64,
    pub view: View,
    history: Option<History>,
}

impl State {
    pub fn new(views: Finalized, archive: Option<History>) -> Result<Self> {
        let v = views.latest();
        if let Some(h) = archive.as_ref().filter(|h| h.first().is_some()) {
            let low = h.first().unwrap();
            ensure!(
                low <= v.height() + 1 && h.head().unwrap().0 >= v.height(),
                "history does not cover this Firewood head"
            );
            if v.height() >= low {
                let block = h.block(v.height())?.context("missing archive head")?;
                ensure!(
                    block.hash == v.block_hash() && block.root == v.root(),
                    "Firewood and archive disagree"
                );
            } else {
                ensure!(
                    h.block(low)?.context("missing first block")?.parent_hash == v.block_hash(),
                    "wrong archive parent"
                );
            }
        }
        Ok(Self { views, archive })
    }
    pub fn first(&self) -> u64 {
        self.archive
            .as_ref()
            .and_then(History::first)
            .map(|n| n.saturating_sub(1))
            .unwrap_or(u64::MAX)
            .min(self.views.oldest())
    }
    pub fn pin(&self, n: u64) -> Option<Pinned> {
        if n == wire::LATEST {
            let view = self.views.latest();
            return Some(Pinned {
                height: view.height(),
                view,
                history: None,
            });
        }
        if let Some(view) = self.views.get(n) {
            return Some(Pinned {
                height: n,
                view,
                history: None,
            });
        }
        let h = self.archive.as_ref()?;
        // Finalized is published just before the archive sync. A reader may
        // use the previous durable height until the writer catches up.
        let through = h.head()?.0.min(self.views.latest().height());
        if n > through || n < h.first()?.saturating_sub(1) {
            return None;
        }
        let view = self.views.get(through)?;
        Some(Pinned {
            height: n,
            view,
            history: Some(h.clone()),
        })
    }
}

impl Pinned {
    pub fn account(&self, a: &store::Address) -> Result<Option<store::Account>> {
        if let Some(h) = &self.history {
            if let Some(old) = h.account_after(*a, self.height, self.view.height())? {
                return Ok(old.map(|a| store::Account {
                    nonce: a.nonce,
                    balance: a.balance,
                    code_hash: a.code_hash,
                    multicoin: a.multicoin,
                }));
            }
        }
        Ok(self.view.account(a)?)
    }
    pub fn slot(&self, a: &store::Address, k: &H256) -> Result<H256> {
        if let Some(h) = &self.history {
            if let Some(old) = h.slot_after(*a, *k, self.height, self.view.height())? {
                return Ok(old);
            }
        }
        Ok(self.view.storage(a, k)?)
    }
}

#[derive(Default)]
struct Binding {
    candidate: Option<BlockInfo>,
    accepted: Option<BlockInfo>,
    metadata: Option<ArchiveMeta>,
}

pub struct Hub {
    pub state: State,
    clients: Mutex<Vec<std::sync::Weak<socket::Client>>>,
    ids: Mutex<HashMap<H256, Binding>>,
    pub dir: PathBuf,
}

impl Hub {
    pub fn new(state: State, dir: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            state,
            dir,
            clients: Mutex::new(Vec::new()),
            ids: Mutex::new(HashMap::new()),
        })
    }
    pub fn recover(&self, store: &mut store::Store, net: sae::net::Net) -> Result<()> {
        let Some(history) = &self.state.archive else {
            return Ok(());
        };
        let Some((end, _)) = history.head() else {
            return Ok(());
        };
        let start = store.height();
        if end == start {
            return Ok(());
        }
        let (base, mut headers, mut clock) = crate::snapshot::context(&self.dir)?;
        ensure!(
            Some(base + 1) == history.first() && base <= start,
            "inconsistent archive boundary"
        );
        let first = start.saturating_sub(256);
        headers.retain(|&n, _| n >= first);
        for n in first.max(base + 1)..=start {
            let b = history.block(n)?.context("missing archive header")?;
            let (header, hash) = sae::header::decode_head(&b.inner)?;
            ensure!(
                header.number == n && hash.0 == b.hash,
                "archive header mismatch"
            );
            headers.insert(n, header);
            if n == start {
                let [s, f, e, t, p] = b.clock;
                clock = sae::gastime::settled_gas_time(t, p, s, f, e)?;
            }
        }
        if let Some(c) = store.clock() {
            ensure!(
                c == node::layers::clock_fields(&headers[&start], clock),
                "archive clock mismatch"
            );
        }
        let suffix = (start + 1..=end).map(|height| {
            let b = history
                .block(height)?
                .context("archive hole during recovery")?;
            let block = sae::header::decode_block(&b.inner)?;
            let info = BlockInfo {
                height,
                hash: b.hash,
                parent: b.parent_hash,
                id: b.id,
                parent_id: b.parent_id,
                time_ms: block.header.block_time().0 * 1000
                    + block.header.block_time().1 / 1_000_000,
                backfill: true,
            };
            self.seen(info);
            self.executing(info);
            self.accepting(info);
            Ok(Arc::new(buddy::Blk {
                height,
                hash: block.hash,
                parent: block.header.parent_hash,
                raw: b.inner,
                block,
                status: buddy::Status::Accepted,
                backfill: true,
                recv_ns: 0,
                send_ns: 0,
                rx_wall: 0,
                rx_mono: 0,
                parse_ns: 0,
                decode_ns: 0,
            }))
        });
        node::layers::replay(store, net, self, headers, clock, suffix)
    }
    fn push(&self, f: Frame) {
        let bytes: Arc<[u8]> = f.finish().into();
        self.clients.lock().unwrap().retain(|w| {
            w.upgrade()
                .is_some_and(|client| client.offer(bytes.clone()))
        });
    }
    fn active(&self) -> bool {
        !self.clients.lock().unwrap().is_empty()
    }
}

impl Observer for Hub {
    fn seen(&self, b: BlockInfo) {
        // The follower also requests predecessor headers for BLOCKHASH.
        if b.height > self.state.views.latest().height() {
            self.push(Frame::block(wire::SEEN, &b));
        }
    }
    fn executing(&self, b: BlockInfo) {
        if b.height > self.state.views.latest().height() {
            self.ids
                .lock()
                .unwrap()
                .entry(b.hash)
                .or_default()
                .candidate = Some(b);
        }
    }
    fn verified(&self, b: BlockInfo, valid: bool) {
        self.push(Frame::block(
            if valid { wire::VERIFIED } else { wire::INVALID },
            &b,
        ));
        if !valid {
            let mut map = self.ids.lock().unwrap();
            if map
                .get(&b.hash)
                .is_some_and(|e| e.accepted.is_none() && e.candidate.is_some_and(|v| v.id == b.id))
            {
                map.remove(&b.hash);
            }
        }
    }
    fn preference(&self, b: BlockInfo) {
        self.push(Frame::block(wire::PREFERENCE, &b));
    }
    fn wants_archive(&self) -> bool {
        self.state.archive.is_some()
    }
    fn accepting(&self, b: BlockInfo) {
        if b.height > self.state.views.latest().height() {
            self.ids.lock().unwrap().entry(b.hash).or_default().accepted = Some(b);
        }
    }
    fn archive(&self, b: BlockInfo, meta: ArchiveMeta) {
        if b.height > self.state.views.latest().height() {
            self.ids.lock().unwrap().entry(b.hash).or_default().metadata = Some(meta);
        }
    }
    fn schedule(&self, s: Forecast) {
        if self.active() {
            self.push(Frame::forecast(&s));
        }
    }
}

impl Events for Hub {
    fn seed(
        &self,
        height: u64,
        headers: &BTreeMap<u64, sae::header::CHeader>,
        clock: sae::gastime::GasTime,
    ) -> Result<()> {
        if self
            .state
            .archive
            .as_ref()
            .is_some_and(|a| a.first().is_none())
        {
            crate::snapshot::save_context(&self.dir, height, headers, clock)?;
        }
        Ok(())
    }
    fn backfill_verified(&self, b: &buddy::Blk, valid: bool) {
        let info = self
            .ids
            .lock()
            .unwrap()
            .get(&b.hash.0)
            .and_then(|entry| entry.candidate);
        if let Some(info) = info {
            self.verified(info, valid);
        }
    }
    fn overlay(&self, b: &buddy::Blk, delta: &Delta) {
        if !self.active() {
            return;
        }
        let info = self
            .ids
            .lock()
            .unwrap()
            .get(&b.hash.0)
            .and_then(|entry| entry.candidate);
        if let Some(info) = info {
            self.push(Frame::overlay(&info, delta));
        }
    }
    fn accepted(&self, item: &Executed, parent: &View, current: &View) -> Result<()> {
        let b = &item.block;
        let binding = {
            let mut map = self.ids.lock().unwrap();
            let binding = map.remove(&b.hash.0).context("unidentified final block")?;
            if map.len() > 2048 || !b.backfill {
                map.retain(|_, v| {
                    v.accepted
                        .or(v.candidate)
                        .is_some_and(|id| id.height > b.height)
                });
            }
            binding
        };
        let info = binding.accepted.context("missing accepted wrapper id")?;
        ensure!(
            info.height == b.height && info.hash == b.hash.0 && info.parent == parent.block_hash(),
            "accepted block identity mismatch"
        );
        let already_archived = if let Some(h) = self
            .state
            .archive
            .as_ref()
            .filter(|h| h.head().is_some_and(|(n, _)| n >= b.height))
        {
            let old = h.block(b.height)?.context("missing archived block")?;
            ensure!(
                old.hash == b.hash.0
                    && old.id == info.id
                    && old.root == current.root()
                    && old.inner == b.raw
                    && old.clock == node::layers::clock_fields(&b.block.header, item.clock),
                "archive replay mismatch at {}",
                b.height
            );
            true
        } else {
            false
        };
        let mut f = Frame::block(wire::FINALIZED, &info);
        f.bytes(&current.root());
        self.push(f);
        if already_archived {
            return Ok(());
        }
        if let Some(history) = &self.state.archive {
            let meta = binding.metadata.context("missing proposer wrapper")?;
            let block = history::Block {
                height: b.height,
                hash: b.hash.0,
                parent_hash: b.parent.0,
                root: current.root(),
                id: info.id,
                parent_id: info.parent_id,
                timestamp: b.block.header.time,
                parent_time: item.parent_time,
                parent_proposer_time: meta.parent_time_s,
                base_fee: item.base_fee,
                gas_consumed: item.gas,
                clock: node::layers::clock_fields(&b.block.header, item.clock),
                p_height: meta.parent_p_height,
                validators: meta
                    .validators
                    .context("missing historical validator weights")?
                    .validators
                    .iter()
                    .map(|(id, w)| (id.0, *w))
                    .collect(),
                wrapped: Arc::unwrap_or_clone(meta.raw),
                inner: b.raw.clone(),
            };
            let receipts: Vec<_> = item
                .receipts
                .iter()
                .map(|t| history::Receipt {
                    hash: t.hash.0,
                    status: t.status,
                    gas_used: t.gas_used,
                    cumulative_gas_used: t.cumulative_gas_used,
                    logs: t
                        .receipt
                        .logs()
                        .iter()
                        .map(|l| history::Log {
                            address: l.address.0 .0,
                            topics: l.data.topics().iter().map(|t| t.0).collect(),
                            data: l.data.data.to_vec(),
                        })
                        .collect(),
                })
                .collect();
            history.append(&block, &receipts, &old_values(parent, &item.delta)?)?;
        }
        Ok(())
    }
}

fn old_values(parent: &View, delta: &Delta) -> Result<Vec<Change>> {
    let mut old = Vec::new();
    for (keys, aw) in delta.keys.iter().zip(&delta.writes.accounts) {
        let a = keys.address;
        if aw.change != AcctChange::None {
            old.push(Change::Account(
                a,
                parent.account_hashed(&aw.key)?.map(|x| history::Account {
                    nonce: x.nonce,
                    balance: x.balance,
                    code_hash: x.code_hash,
                    multicoin: x.multicoin,
                }),
            ));
        }
        if aw.wipe_storage || aw.change == AcctChange::Delete {
            parent.for_each_slot(&aw.key, |_, k, v| {
                old.push(Change::WipedSlot(a, *k, *v));
                Ok(())
            })?;
        }
        for (slot, (hash, _)) in keys.slots.iter().zip(&aw.slots) {
            old.push(Change::Slot(
                a,
                *slot,
                parent.storage_hashed(&aw.key, hash)?,
            ));
        }
    }
    Ok(old)
}
