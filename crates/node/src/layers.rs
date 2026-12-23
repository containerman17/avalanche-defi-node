//! Execution belongs to one writer. Readers pin a finalized Firewood view without
//! acquiring its lock. Consensus owns the preference and the order of acceptance.
use crate::base::{CodeCache, Hashes, StoreBase};
use crate::writes::{self, Delta};
use alloy_primitives::B256;
use anyhow::{bail, ensure, Context, Result};
use buddy::{Blk, Event};
use exec::exec::TxResult;
use sae::{clock, gastime::GasTime, header::CHeader, net::Net, settle::root_owner};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use store::{Spec, Store, View};

pub trait Feed {
    fn next(&mut self, timeout: Duration) -> Option<Event>;
    fn resume(&mut self, from: u64, force: bool);
    fn verified(&mut self, hash: B256, result: std::result::Result<(), String>);
}

pub trait Events {
    fn seed(&self, _height: u64, _headers: &BTreeMap<u64, CHeader>, _clock: GasTime) -> Result<()> {
        Ok(())
    }
    fn executed(&self, item: &Executed);
    fn reset(&self) {}
    fn accepted(&self, item: &Executed, parent: &View, current: &View) -> Result<()>;
}

pub struct Executed {
    pub block: Arc<Blk>,
    pub delta: Delta,
    pub receipts: Arc<Vec<TxResult>>,
    pub parent_time: u64,
    pub base_fee: u64,
    pub gas: u64,
    pub clock: GasTime,
    spec: Option<Spec>,
}

impl Executed {
    /// Backfill gets its root at publication, live proposals already have one.
    pub fn proposal_root(&self) -> Option<store::H256> {
        self.spec.as_ref().map(|s| s.root)
    }
}

pub static STOP: AtomicBool = AtomicBool::new(false);
const WAIT: Duration = Duration::from_millis(200);

pub fn clock_fields(header: &CHeader, c: GasTime) -> [u64; 5] {
    [
        c.t.seconds,
        c.t.fraction,
        c.excess,
        header.target_exponent.unwrap_or(0),
        header.min_price_exponent.unwrap_or(0),
    ]
}

fn seed(
    store: &Store,
    feed: &mut dyn Feed,
    events: &dyn Events,
    queued: &mut VecDeque<Arc<Blk>>,
) -> Result<Option<(CHeader, GasTime, Hashes<'static>)>> {
    let start = store.height();
    let first = start.saturating_sub(256);
    let mut headers = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    feed.resume(first, false);
    while !STOP.load(Ordering::Relaxed) {
        let b = match feed.next(WAIT) {
            Some(Event::Block(b)) => b,
            Some(Event::Fatal(e)) => bail!("follower: {e}"),
            Some(Event::Connected { .. }) => {
                headers.clear();
                hashes.clear();
                queued.clear();
                continue;
            }
            _ => continue,
        };
        let n = b.height;
        ensure!(b.backfill, "live block {n} before checkpoint validation");
        if n < first {
            feed.verified(b.hash, Ok(()));
            continue;
        }
        ensure!(
            n == first + headers.len() as u64,
            "missing seed header before {n}"
        );
        if n > first {
            ensure!(hashes[&(n - 1)] == b.parent, "broken seed chain at {n}");
        }
        headers.insert(n, b.block.header.clone());
        hashes.insert(n, b.hash);
        if n <= start {
            feed.verified(b.hash, Ok(()));
        } else {
            queued.push_back(b);
        }
        if n < start {
            continue;
        }
        ensure!(
            hashes[&start].0 == store.block_hash(),
            "checkpoint block hash mismatch at {start}"
        );
        let parent = &headers[&start];
        let c = if let Some([s, f, e, t, p]) = store.clock() {
            ensure!(
                t == parent.target_exponent.unwrap_or(0)
                    && p == parent.min_price_exponent.unwrap_or(0),
                "checkpoint clock configuration"
            );
            sae::gastime::settled_gas_time(t, p, s, f, e)?
        } else {
            // Imported checkpoints are anchored by a later SAE header.
            let owner = root_owner(&headers[&n]);
            ensure!(
                owner <= start && n <= start + 64,
                "missing settlement for {start}"
            );
            if owner < start {
                continue;
            }
            ensure!(
                headers[&n].root.0 == store.root(),
                "wrong state root after block {start}"
            );
            clock::seed(&headers, start)?
        };
        headers.retain(|&n, _| n <= start);
        hashes.retain(|&n, _| n <= start);
        events.seed(start, &headers, c)?;
        let hashes = Hashes {
            known: std::cell::RefCell::new(hashes),
            fallback: Box::new(|h| bail!("missing BLOCKHASH {h}")),
        };
        return Ok(Some((headers.remove(&start).unwrap(), c, hashes)));
    }
    Ok(None)
}

struct Chain<'a> {
    store: &'a mut Store,
    events: &'a dyn Events,
    net: Net,
    layers: HashMap<B256, Executed>,
    header: CHeader,
    clock: GasTime,
    hashes: Hashes<'a>,
    codes: CodeCache,
    // A header can settle multiple earlier executions together.
    settled_through: u64,
    pending: BTreeMap<u64, (GasTime, Arc<Vec<TxResult>>)>,
}

impl Chain<'_> {
    fn execute(&self, b: Arc<Blk>) -> Result<Executed> {
        let n = b.height;
        let header = &b.block.header;
        ensure!(
            header.number == n && header.parent_hash == b.parent && header.hash() == b.hash,
            "header identity at {n}"
        );
        let mut parent = b.parent;
        let mut path = Vec::new();
        while parent.0 != self.store.block_hash() {
            let l = self.layers.get(&parent).context("unknown ancestor")?;
            path.push(l);
            parent = l.block.parent;
        }
        let (ph, clock, spec) = match path.first() {
            Some(l) => (&l.block.block.header, l.clock, l.spec.as_ref()),
            None => (&self.header, self.clock, None),
        };
        ensure!(n == ph.number + 1, "non-contiguous block {n}");
        let owner = root_owner(header);
        ensure!(
            owner < n && owner >= root_owner(ph),
            "invalid SAE settlement at {n}"
        );
        if owner >= self.store.base_height() {
            let root = if owner <= self.store.height() {
                self.store
                    .root_at(owner)
                    .context("missing finalized settlement root")?
            } else {
                let l = path
                    .iter()
                    .find(|l| l.block.height == owner)
                    .context("missing speculative settlement root")?;
                l.spec.as_ref().context("unrooted ancestor")?.root
            };
            ensure!(
                root == header.root.0,
                "wrong state root after block {owner} settled at {n}"
            );
        }
        let txs: Vec<_> = b
            .block
            .txs
            .iter()
            .map(|tx| alloy_primitives::Bytes::from(tx.raw.clone()))
            .collect();
        ensure!(
            sae::header::tx_root(&txs) == header.tx_hash,
            "transactions root mismatch at {n}"
        );
        // Validate against this branch before returning the verification vote.
        let range = sae::settle::receipt_range(ph, header);
        if !range.is_empty() && *range.start() > self.settled_through {
            let mut receipts = Vec::new();
            for i in range {
                let (gas, txs) = if let Some((gas, txs)) = self.pending.get(&i) {
                    (gas, txs)
                } else {
                    let layer = path
                        .iter()
                        .find(|l| l.block.height == i)
                        .context("missing settlement receipts")?;
                    (&layer.clock, &layer.receipts)
                };
                if i == owner {
                    clock::check_marker(gas, header)?;
                }
                receipts.extend(txs.iter());
            }
            ensure!(
                exec::exec::receipts_root(&receipts) == header.receipt_hash,
                "wrong receipts root at {n}"
            );
        }
        // The parent branch may differ from the previously executed candidate.
        for l in path {
            self.hashes.put(l.block.height, l.block.hash);
        }
        let at = self.store.at(spec);
        let base = StoreBase {
            store: &at,
            hashes: &self.hashes,
            codes: &self.codes,
        };
        let fee = clock::step(&clock, header, 0)?.base_fee;
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sae::run::execute(self.net, &b.block, fee, ph.time, base)
        }))
        .map_err(|_| anyhow::anyhow!("EVM panic at block {n}"))??;
        let gas = out.gas_consumed;
        let after = clock::step(&clock, header, gas)?.after;
        let delta = writes::build(&out.db, &at, n, b.hash.0)?;
        ensure!(
            out.result.txs.len() == b.block.txs.len(),
            "receipt count at {n}"
        );
        let spec = if b.backfill {
            None
        } else {
            Some(self.store.spec(spec, &delta.writes)?)
        };
        Ok(Executed {
            block: b,
            delta,
            receipts: Arc::new(out.result.txs),
            parent_time: ph.time,
            base_fee: fee,
            gas,
            clock: after,
            spec,
        })
    }

    fn persist(&mut self, item: Executed) -> Result<()> {
        let b = &item.block;
        let h = &b.block.header;
        ensure!(
            b.parent.0 == self.store.block_hash() && b.height == self.store.height() + 1,
            "wrong accepted parent at {}",
            b.height
        );
        self.pending.retain(|height, _| *height > root_owner(h));
        let parent = self.store.finalized().latest();
        let expected = item.proposal_root();
        let events = self.events;
        self.store.publish_final(
            &item.delta.writes,
            expected,
            clock_fields(h, item.clock),
            |view| {
                events
                    .accepted(&item, &parent, view)
                    .map_err(|e| store::Error::Corrupt(format!("archive: {e:#}")))
            },
        )?;
        self.hashes.put(b.height, b.hash);
        self.header = h.clone();
        self.clock = item.clock;
        self.pending.insert(b.height, (item.clock, item.receipts));
        Ok(())
    }

    fn accept(
        &mut self,
        height: u64,
        hash: B256,
        after: &mut impl FnMut(u64, u64) -> Result<bool>,
    ) -> Result<bool> {
        if height <= self.store.height() {
            if let Some(known) = self.hashes.known.borrow().get(&height) {
                ensure!(*known == hash, "conflicting final block {height}");
            }
            return Ok(false);
        }
        let mut path = Vec::new();
        let mut cursor = hash;
        while cursor.0 != self.store.block_hash() {
            let l = self
                .layers
                .remove(&cursor)
                .context("accepted unknown block")?;
            cursor = l.block.parent;
            path.push(l);
        }
        ensure!(
            path.first().map(|x| x.block.height) == Some(height),
            "invalid acceptance height"
        );
        for l in path.into_iter().rev() {
            let parent = l.parent_time;
            self.persist(l)?;
            if after(parent, self.header.time)? {
                return Ok(true);
            }
        }
        // Surviving proposals must be rebased after their old parent was committed.
        let mut candidates: Vec<_> = self.layers.drain().map(|(_, l)| l).collect();
        candidates.sort_unstable_by_key(|l| l.block.height);
        for mut l in candidates {
            let parent = if l.block.parent.0 == self.store.block_hash() {
                None
            } else if let Some(p) = self.layers.get(&l.block.parent) {
                p.spec.as_ref()
            } else {
                continue;
            };
            let spec = self.store.spec(parent, &l.delta.writes)?;
            ensure!(
                l.spec.as_ref().map(|s| s.root) == Some(spec.root),
                "proposal changed after acceptance"
            );
            l.spec = Some(spec);
            self.layers.insert(l.block.hash, l);
        }
        Ok(false)
    }
}

fn new_chain<'a>(
    store: &'a mut Store,
    net: Net,
    events: &'a dyn Events,
    header: CHeader,
    clock: GasTime,
    hashes: Hashes<'a>,
) -> Chain<'a> {
    Chain {
        settled_through: store.height(),
        store,
        events,
        net,
        header,
        clock,
        hashes,
        layers: HashMap::new(),
        pending: BTreeMap::new(),
        codes: CodeCache::default(),
    }
}

// A crash may leave a valid archive suffix ahead of the reopened trie.
pub fn replay(
    store: &mut Store,
    net: Net,
    events: &dyn Events,
    mut headers: BTreeMap<u64, CHeader>,
    clock: GasTime,
    blocks: impl Iterator<Item = Result<Arc<Blk>>>,
) -> Result<()> {
    let start = store.height();
    let known: BTreeMap<_, _> = headers.iter().map(|(h, v)| (*h, v.hash())).collect();
    ensure!(
        known.get(&start).context("missing replay predecessor")?.0 == store.block_hash(),
        "archive replay parent hash"
    );
    events.seed(start, &headers, clock)?;
    let header = headers.remove(&start).unwrap();
    let hashes = Hashes {
        known: std::cell::RefCell::new(known),
        fallback: Box::new(|h| bail!("missing BLOCKHASH {h}")),
    };
    let mut chain = new_chain(store, net, events, header, clock, hashes);
    for b in blocks {
        if STOP.load(Ordering::Relaxed) {
            break;
        }
        let item = chain.execute(b?)?;
        chain.persist(item)?;
    }
    Ok(())
}

pub fn follow(store: &mut Store, net: Net, feed: &mut dyn Feed, events: &dyn Events) -> Result<()> {
    follow_until(store, net, feed, events, |_, _| Ok(false)).map(drop)
}

/// Stop at the first requested finalized block, including inside a multi-block
/// acceptance. The caller can reopen its checkpoint and resume from there.
pub fn follow_until(
    store: &mut Store,
    net: Net,
    feed: &mut dyn Feed,
    events: &dyn Events,
    mut after: impl FnMut(u64, u64) -> Result<bool>,
) -> Result<bool> {
    ensure!(
        store.is_firewood() && store.config().network_id == net.config().network_id as u64,
        "expected a matching Firewood checkpoint"
    );
    let mut queued = VecDeque::new();
    let Some((header, clock, hashes)) = seed(store, feed, events, &mut queued)? else {
        return Ok(false);
    };
    let mut chain = new_chain(store, net, events, header, clock, hashes);
    while !STOP.load(Ordering::Relaxed) {
        let Some(event) = queued
            .pop_front()
            .map(Event::Block)
            .or_else(|| feed.next(WAIT))
        else {
            continue;
        };
        match event {
            Event::Block(b) => {
                let hash = b.hash;
                if b.height <= chain.store.height() || chain.layers.contains_key(&hash) {
                    feed.verified(hash, Ok(()));
                    continue;
                }
                if b.backfill {
                    if !chain.layers.is_empty() {
                        chain.layers.clear();
                        events.reset();
                    }
                    let exec = chain.execute(b);
                    let parent = chain.header.time;
                    let result = exec.and_then(|item| chain.persist(item));
                    feed.verified(
                        hash,
                        result.as_ref().map(|_| ()).map_err(|e| format!("{e:#}")),
                    );
                    result?;
                    if after(parent, chain.header.time)? {
                        return Ok(true);
                    }
                } else {
                    ensure!(chain.layers.len() < 256, "too many unfinalized candidates");
                    match chain.execute(b) {
                        Ok(l) => {
                            // Speculative readers see only a proposal we could retain.
                            events.executed(chain.layers.entry(hash).or_insert(l));
                            feed.verified(hash, Ok(()));
                        }
                        Err(e) => {
                            feed.verified(hash, Err(format!("{e:#}")));
                        }
                    }
                }
            }
            Event::Accepted(a) => {
                if chain.accept(a.height, a.hash, &mut after)? {
                    return Ok(true);
                }
            }
            Event::Connected { .. } => {
                chain.layers.clear();
                events.reset();
            }
            Event::Fatal(e) => bail!("follower: {e}"),
            _ => {}
        }
    }
    Ok(false)
}
