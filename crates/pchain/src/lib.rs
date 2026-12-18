//! Primary network validator set at a P-Chain height, and the expected
//! C-Chain proposer, from ACCEPTED P-Chain blocks only. Staking logic only;
//! nothing is verified. Pure: no network, no clock, no threads.
//!
//! The state is the current primary network stakers (plus the primary
//! current supply and the potential rewards, which auto-renewed validators
//! need), loaded from a text snapshot and updated by `apply`. A window of
//! recent validator sets is kept in RAM and in saved snapshots.

pub mod cb58;
pub mod codec;
pub mod reward;
pub mod sampler;
mod snapshot;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use codec::{Block, Tx, TxBody};

/// Number of recent P-Chain heights whose validator sets stay answerable.
/// A live C-Chain block names a P-Chain height chosen by its builder as
/// max(parent's, builder tip - up to 64) (`vms/platformvm/validators/manager.go:30`,
/// `vms/proposervm/vm.go:911-915`); 1,024 leaves a wide margin.
pub const DEFAULT_WINDOW: u64 = 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NodeId(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TxId(pub [u8; 32]);

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "NodeID-{}", cb58::encode(&self.0))
    }
}
impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl std::str::FromStr for NodeId {
    type Err = Error;
    fn from_str(s: &str) -> std::result::Result<Self, Error> {
        let b = s.strip_prefix("NodeID-").and_then(cb58::decode).ok_or_else(|| Error::Snapshot(format!("bad node id {s}")))?;
        Ok(NodeId(b.try_into().map_err(|_| Error::Snapshot(format!("bad node id {s}")))?))
    }
}
impl fmt::Display for TxId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&cb58::encode(&self.0))
    }
}
impl fmt::Debug for TxId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
pub(crate) fn id32(s: &str) -> std::result::Result<[u8; 32], Error> {
    cb58::decode(s).and_then(|b| b.try_into().ok()).ok_or_else(|| Error::Snapshot(format!("bad id {s}")))
}

#[derive(Debug)]
pub enum Error {
    /// Malformed bytes: unknown type, short read, trailing bytes.
    Parse(String),
    /// The block does not extend the last applied block.
    WrongParent { want: [u8; 32], got: [u8; 32] },
    WrongHeight { want: u64, got: u64 },
    /// A block or tx type that cannot appear in an accepted block after the
    /// snapshot (pre-Banff or pre-Durango rules), or one in the wrong place.
    Unsupported(String),
    /// The block does not fit the state (unknown staker, double validator).
    Inconsistent(String),
    Snapshot(String),
    Io(std::io::Error),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

/// Network rules that the staking logic depends on.
#[derive(Debug, Clone, Copy)]
pub struct Network {
    pub name: &'static str,
    pub reward: reward::Config,
    /// `MaxValidatorStake` (`genesis/genesis_*.go`), caps auto-renew restaking.
    pub max_validator_stake: u64,
}
pub const FUJI: Network = Network {
    name: "fuji",
    reward: reward::Config::new(1785250800), // Helicon 2026-07-28 15:00 UTC
    max_validator_stake: 3_000_000 * 1_000_000_000,
};
pub const MAINNET: Network = Network {
    name: "mainnet",
    reward: reward::Config::new(1790089200), // Helicon 2026-09-22 15:00 UTC
    max_validator_stake: 3_000_000 * 1_000_000_000,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Primary validator (AddPermissionlessValidatorTx, or a legacy AddValidatorTx).
    Validator,
    /// Primary auto-renewed validator (AddAutoRenewedValidatorTx, Helicon).
    AutoRenewed,
    /// Primary delegator.
    Delegator,
    /// Permissionless staker of another subnet: kept only so its reward tx is known.
    Subnet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staker {
    pub kind: Kind,
    pub node: NodeId,
    pub tx: TxId,
    pub weight: u64,
    pub start: u64,
    pub end: u64,
    /// Potential reward (0 for subnet stakers).
    pub reward: u64,
    /// Validators: delegation shares and the delegatee reward accrued in
    /// this period. Auto-renewed: compound shares and next period.
    pub shares: u32,
    pub delegatee: u64,
    pub compound: u32,
    pub period: u64,
}

/// A primary network validator set in canonical order (node ID bytes, the
/// order the proposervm windower sorts in).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSet {
    pub validators: Vec<(NodeId, u64)>,
    pub total: u64,
    heap: sampler::WeightedHeap,
}
impl PartialEq for sampler::WeightedHeap {
    fn eq(&self, _: &Self) -> bool {
        true // derived from validators
    }
}
impl Eq for sampler::WeightedHeap {}

impl ValidatorSet {
    pub fn new(map: &BTreeMap<NodeId, u64>) -> ValidatorSet {
        let validators: Vec<(NodeId, u64)> = map.iter().map(|(k, v)| (*k, *v)).collect();
        let weights: Vec<u64> = validators.iter().map(|v| v.1).collect();
        let total = weights.iter().sum();
        ValidatorSet { heap: sampler::WeightedHeap::new(&weights), validators, total }
    }
    pub fn proposer(&self, chain_id: [u8; 32], c_height: u64, slot: u64) -> Option<NodeId> {
        let source = u64::from_be_bytes(chain_id[..8].try_into().unwrap());
        let i = sampler::expected_index(&self.heap, self.total, source, c_height, slot)?;
        Some(self.validators[i].0)
    }
    pub fn weight(&self, node: &NodeId) -> u64 {
        self.validators.binary_search_by(|v| v.0.cmp(node)).map(|i| self.validators[i].1).unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub window: u64,
}
impl Default for Config {
    fn default() -> Self {
        Config { window: DEFAULT_WINDOW }
    }
}

/// Old primary weights for an archive catching up in ascending C height order.
pub struct SeedHistory {
    pub from: u64,
    pub changes: VecDeque<(u64, NodeId, u64)>,
}

/// The committed state (a snapshot describes exactly this).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    pub height: u64,
    pub id: [u8; 32],
    pub time: u64,
    pub supply: u64,
    pub stakers: HashMap<TxId, Staker>,
    /// Primary validator staker of each node.
    pub validator_tx: HashMap<NodeId, TxId>,
    /// Primary weight per node (validator plus delegators).
    pub weights: BTreeMap<NodeId, u64>,
}

/// Clone: a scratch copy to dry-run a block before it is accepted (the follower's P verify).
#[derive(Clone)]
pub struct PChain {
    dir: PathBuf,
    net: Network,
    cfg: Config,
    st: State,
    /// An accepted proposal block waiting for its commit or abort block.
    pending: Option<Block>,
    /// Validator sets at the heights where the set changed (ascending).
    history: VecDeque<(u64, Arc<ValidatorSet>)>,
    /// Lowest height `validators` answers.
    history_from: u64,
}

fn inc(w: &mut BTreeMap<NodeId, u64>, node: NodeId, by: u64) -> Result<()> {
    let e = w.entry(node).or_insert(0);
    *e = e.checked_add(by).ok_or_else(|| Error::Inconsistent("weight overflow".into()))?;
    Ok(())
}
fn dec(w: &mut BTreeMap<NodeId, u64>, node: NodeId, by: u64) -> Result<()> {
    let e = w.get_mut(&node).ok_or_else(|| Error::Inconsistent(format!("no weight for {node}")))?;
    *e = e.checked_sub(by).ok_or_else(|| Error::Inconsistent(format!("weight underflow for {node}")))?;
    if *e == 0 {
        w.remove(&node);
    }
    Ok(())
}

impl State {
    fn add(&mut self, s: Staker) -> Result<()> {
        if self.stakers.contains_key(&s.tx) {
            return Err(Error::Inconsistent(format!("staker {} exists", s.tx)));
        }
        match s.kind {
            Kind::Validator | Kind::AutoRenewed => {
                if self.validator_tx.insert(s.node, s.tx).is_some() {
                    return Err(Error::Inconsistent(format!("{} is already a validator", s.node)));
                }
                inc(&mut self.weights, s.node, s.weight)?;
            }
            Kind::Delegator => {
                if !self.validator_tx.contains_key(&s.node) {
                    return Err(Error::Inconsistent(format!("delegator {} to non-validator {}", s.tx, s.node)));
                }
                inc(&mut self.weights, s.node, s.weight)?;
            }
            Kind::Subnet => {}
        }
        self.stakers.insert(s.tx, s);
        Ok(())
    }

    fn remove(&mut self, tx: &TxId) -> Result<Staker> {
        let s = self.stakers.remove(tx).ok_or_else(|| Error::Inconsistent(format!("unknown staker {tx}")))?;
        match s.kind {
            Kind::Validator | Kind::AutoRenewed => {
                self.validator_tx.remove(&s.node);
                dec(&mut self.weights, s.node, s.weight)?;
            }
            Kind::Delegator => dec(&mut self.weights, s.node, s.weight)?,
            Kind::Subnet => {}
        }
        Ok(s)
    }

    fn mint(&mut self, net: &Network, start: u64, duration: u64, weight: u64) -> u64 {
        let r = reward::primary(&net.reward, start, duration, weight, self.supply);
        self.supply += r;
        r
    }

    fn unmint(&mut self, s: &Staker) -> Result<()> {
        self.supply = self.supply.checked_sub(s.reward).ok_or_else(|| Error::Inconsistent("supply underflow".into()))?;
        Ok(())
    }

    /// A decision (standard) tx at chain time `self.time`.
    fn decision(&mut self, net: &Network, tx: &Tx) -> Result<()> {
        let t = self.time;
        match &tx.body {
            TxBody::AddPermissionlessValidator { node, end, weight, subnet, shares } => {
                let mut s = Staker {
                    kind: Kind::Subnet,
                    node: *node,
                    tx: tx.id,
                    weight: *weight,
                    start: t,
                    end: *end,
                    reward: 0,
                    shares: 0,
                    delegatee: 0,
                    compound: 0,
                    period: 0,
                };
                if *subnet == [0; 32] {
                    let d = end.checked_sub(t).ok_or_else(|| Error::Inconsistent("end before start".into()))?;
                    s.kind = Kind::Validator;
                    s.shares = *shares;
                    s.reward = self.mint(net, t, d, *weight);
                }
                self.add(s)
            }
            TxBody::AddPermissionlessDelegator { node, end, weight, subnet } => {
                let mut s = Staker {
                    kind: Kind::Subnet,
                    node: *node,
                    tx: tx.id,
                    weight: *weight,
                    start: t,
                    end: *end,
                    reward: 0,
                    shares: 0,
                    delegatee: 0,
                    compound: 0,
                    period: 0,
                };
                if *subnet == [0; 32] {
                    let d = end.checked_sub(t).ok_or_else(|| Error::Inconsistent("end before start".into()))?;
                    s.kind = Kind::Delegator;
                    s.reward = self.mint(net, t, d, *weight);
                }
                self.add(s)
            }
            TxBody::AddAutoRenewedValidator { node, weight, shares, compound, period } => {
                let reward = self.mint(net, t, *period, *weight);
                self.add(Staker {
                    kind: Kind::AutoRenewed,
                    node: *node,
                    tx: tx.id,
                    weight: *weight,
                    start: t,
                    end: t + period,
                    reward,
                    shares: *shares,
                    delegatee: 0,
                    compound: *compound,
                    period: *period,
                })
            }
            TxBody::SetAutoRenewedValidatorConfig { tx: target, compound, period } => {
                let s = self
                    .stakers
                    .get_mut(target)
                    .filter(|s| s.kind == Kind::AutoRenewed)
                    .ok_or_else(|| Error::Inconsistent(format!("no auto-renewed validator {target}")))?;
                s.compound = *compound;
                s.period = *period;
                Ok(())
            }
            TxBody::Other { .. } => Ok(()),
            TxBody::Legacy { type_id } => Err(Error::Unsupported(format!("tx type {type_id} is not allowed after Durango"))),
            TxBody::AdvanceTime | TxBody::RewardValidator { .. } | TxBody::RewardAutoRenewedValidator { .. } => {
                Err(Error::Unsupported(format!("proposal tx {} in a decision position", tx.id)))
            }
        }
    }

    /// The proposal tx of a Banff proposal block, with its outcome.
    fn proposal(&mut self, net: &Network, tx: &Tx, commit: bool) -> Result<()> {
        match &tx.body {
            TxBody::RewardValidator { tx: target } => {
                if self.stakers.get(target).map(|s| s.kind) == Some(Kind::AutoRenewed) {
                    return Err(Error::Inconsistent(format!("RewardValidatorTx for auto-renewed {target}")));
                }
                let s = self.remove(target)?;
                match (s.kind, commit) {
                    (Kind::Subnet, _) => {}
                    (_, false) => self.unmint(&s)?,
                    (Kind::Delegator, true) => {
                        let v = self
                            .validator_tx
                            .get(&s.node)
                            .and_then(|vtx| self.stakers.get_mut(vtx))
                            .ok_or_else(|| Error::Inconsistent(format!("delegator {} without validator", s.tx)))?;
                        let (delegatee, _) = reward::split(s.reward, v.shares);
                        v.delegatee += delegatee;
                    }
                    _ => {}
                }
                Ok(())
            }
            TxBody::RewardAutoRenewedValidator { tx: target } => {
                let s = self
                    .stakers
                    .get(target)
                    .filter(|s| s.kind == Kind::AutoRenewed)
                    .cloned()
                    .ok_or_else(|| Error::Inconsistent(format!("no auto-renewed validator {target}")))?;
                if !commit {
                    self.remove(target)?;
                    return self.unmint(&s);
                }
                if s.period == 0 {
                    self.remove(target)?;
                    return Ok(());
                }
                self.renew(net, s)
            }
            _ => Err(Error::Unsupported(format!("proposal tx {} of this type", tx.id))),
        }
    }

    /// `restakeAutoRenewedValidatorOnCommit` (proposal_tx_executor.go).
    fn renew(&mut self, net: &Network, s: Staker) -> Result<()> {
        let bad = || Error::Inconsistent("restake arithmetic".into());
        let (mut rv, _) = reward::split(s.reward, s.compound);
        let (mut rd, _) = reward::split(s.delegatee, s.compound);
        let capacity = net.max_validator_stake.checked_sub(s.weight).ok_or_else(bad)?;
        let total = rv.checked_add(rd).ok_or_else(bad)?;
        if total > capacity {
            rv = (rv as u128 * capacity as u128 / total as u128) as u64;
            rd = capacity - rv;
        }
        let weight = s.weight.checked_add(rv).and_then(|w| w.checked_add(rd)).ok_or_else(bad)?;
        let start = s.end;
        let reward = self.mint(net, start, s.period, weight);
        dec(&mut self.weights, s.node, s.weight)?;
        inc(&mut self.weights, s.node, weight)?;
        let v = self.stakers.get_mut(&s.tx).unwrap();
        v.weight = weight;
        v.start = start;
        v.end = start + s.period;
        v.reward = reward;
        v.delegatee = 0;
        Ok(())
    }
}

impl PChain {
    /// Opens the state in `dir`: the newest valid local snapshot if it is
    /// newer than `built_in_snapshot`, else the built-in one (plain text or
    /// zlib-compressed text).
    pub fn open(dir: &Path, built_in_snapshot: &[u8]) -> Result<PChain> {
        Self::open_with_history(dir, built_in_snapshot).map(|(pc, _)| pc)
    }

    /// A restored release may carry more validator history than the live window.
    pub fn open_with_history(dir: &Path, built_in_snapshot: &[u8]) -> Result<(PChain, Option<SeedHistory>)> {
        Self::open_snapshot(dir, built_in_snapshot, Config::default(), true)
    }

    pub fn open_with(dir: &Path, built_in_snapshot: &[u8], cfg: Config) -> Result<PChain> {
        Self::open_snapshot(dir, built_in_snapshot, cfg, true).map(|(pc, _)| pc)
    }

    /// An explicit seed can predate all local checkpoints. The earlier validator
    /// weights are needed when rebuilding an archive from an older C-Chain root.
    pub fn from_snapshot(dir: &Path, snapshot: &[u8]) -> Result<PChain> {
        Self::from_snapshot_with_history(dir, snapshot).map(|(pc, _)| pc)
    }

    pub fn from_snapshot_with_history(dir: &Path, snapshot: &[u8]) -> Result<(PChain, Option<SeedHistory>)> {
        Self::open_snapshot(dir, snapshot, Config::default(), false)
    }

    fn open_snapshot(dir: &Path, built_in_snapshot: &[u8], cfg: Config, resume: bool) -> Result<(PChain, Option<SeedHistory>)> {
        let text = snapshot::unpack(built_in_snapshot)?;
        let mut best = snapshot::parse(&text, cfg.window)?;
        for (_, path) in if resume { snapshot::local_files(dir)? } else { vec![] } {
            // A torn or wrong-checksum file is skipped.
            let Ok(text) = std::fs::read(&path) else { continue };
            let Ok(s) = snapshot::parse(&text, cfg.window) else { continue };
            if s.net.name == best.net.name && s.st.height > best.st.height {
                best = s;
            }
        }
        let mut c = PChain {
            dir: dir.to_path_buf(),
            net: best.net,
            cfg,
            st: best.st,
            pending: None,
            history: best.history.into_iter().map(|(h, s)| (h, Arc::new(s))).collect(),
            history_from: best.history_from,
        };
        c.prune();
        Ok((c, best.seed))
    }

    pub fn network(&self) -> &Network {
        &self.net
    }

    pub fn height(&self) -> u64 {
        self.pending.as_ref().map_or(self.st.height, |b| b.height)
    }

    /// The state saved in a snapshot excludes a pending proposal.
    pub fn committed(&self) -> (u64, [u8; 32]) {
        (self.st.height, self.st.id)
    }

    /// ID of the last applied block.
    pub fn last_id(&self) -> [u8; 32] {
        self.pending.as_ref().map_or(self.st.id, |b| b.id)
    }

    /// Chain time (unix seconds) after the last committed block.
    pub fn time(&self) -> u64 {
        self.st.time
    }

    /// The current stakers (any order).
    pub fn stakers(&self) -> impl Iterator<Item = &Staker> {
        self.st.stakers.values()
    }

    pub fn supply(&self) -> u64 {
        self.st.supply
    }

    /// Applies the next accepted block; returns the new height. On error the
    /// state is unchanged.
    pub fn apply(&mut self, bytes: &[u8]) -> Result<u64> {
        let b = codec::parse_block(bytes)?;
        if b.parent != self.last_id() {
            return Err(Error::WrongParent { want: self.last_id(), got: b.parent });
        }
        if b.height != self.height() + 1 {
            return Err(Error::WrongHeight { want: self.height() + 1, got: b.height });
        }
        match b.type_id {
            codec::BANFF_STANDARD => {
                if self.pending.is_some() {
                    return Err(Error::Unsupported("standard block after a proposal block".into()));
                }
                let mut st = self.st.clone();
                st.time = b.time.unwrap();
                for tx in &b.txs {
                    st.decision(&self.net, tx)?;
                }
                self.commit(st, &b);
            }
            codec::BANFF_PROPOSAL => {
                if self.pending.is_some() {
                    return Err(Error::Unsupported("proposal block after a proposal block".into()));
                }
                match b.proposal.as_ref().map(|t| &t.body) {
                    Some(TxBody::RewardValidator { .. } | TxBody::RewardAutoRenewedValidator { .. }) => {}
                    _ => return Err(Error::Unsupported("proposal block without a reward tx".into())),
                }
                // Its changes are written at the option block's height
                // (block/executor/acceptor.go optionBlock), so nothing changes here.
                self.pending = Some(b);
            }
            codec::BANFF_COMMIT | codec::BANFF_ABORT => {
                let p = self.pending.as_ref().ok_or_else(|| Error::Unsupported("option block without a proposal".into()))?;
                let mut st = self.st.clone();
                st.time = p.time.unwrap();
                for tx in &p.txs {
                    st.decision(&self.net, tx)?;
                }
                st.proposal(&self.net, p.proposal.as_ref().unwrap(), b.type_id == codec::BANFF_COMMIT)?;
                self.pending = None;
                self.commit(st, &b);
            }
            t => return Err(Error::Unsupported(format!("pre-Banff block type {t}"))),
        }
        Ok(self.height())
    }

    fn commit(&mut self, mut st: State, b: &Block) {
        st.height = b.height;
        st.id = b.id;
        let changed = st.weights != self.st.weights;
        self.st = st;
        if changed {
            self.history.push_back((b.height, Arc::new(ValidatorSet::new(&self.st.weights))));
        }
        self.prune();
    }

    fn prune(&mut self) {
        let lowest = self.height().saturating_sub(self.cfg.window);
        self.history_from = self.history_from.max(lowest);
        while self.history.len() >= 2 && self.history[1].0 <= self.history_from {
            self.history.pop_front();
        }
    }

    /// Lowest height `validators` can answer.
    pub fn oldest_height(&self) -> u64 {
        self.history_from
    }

    /// The primary network validator set after the block at `p_height`, if
    /// that height is within the window.
    pub fn validators(&self, p_height: u64) -> Option<Arc<ValidatorSet>> {
        if p_height > self.height() || p_height < self.history_from {
            return None;
        }
        let i = self.history.partition_point(|(h, _)| *h <= p_height);
        if i == 0 {
            return None;
        }
        Some(self.history[i - 1].1.clone())
    }

    /// Post-Durango expected proposer of the C-Chain (or any primary network
    /// chain `chain_id`) block at `c_height` in `slot`. Pass the PARENT
    /// block's P-Chain height and slot = (block time - parent time) / 5 s
    /// (`vms/proposervm/block.go` verifyPostDurangoBlockDelay). None if the
    /// height is outside the window or the set is empty (anyone may propose).
    pub fn proposer(&self, chain_id: [u8; 32], p_height: u64, c_height: u64, slot: u64) -> Option<NodeId> {
        let set = self.validators(p_height)?;
        set.proposer(chain_id, c_height, slot)
    }

    /// Writes the committed state and the window as a text snapshot into
    /// `dir` (temp file, fsync, rename, fsync dir) and keeps the newest two.
    /// A pending proposal block is not included: after a restart the caller
    /// fetches it again (`last_id` names its parent).
    pub fn save(&self) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.dir)?;
        let text = self.snapshot_text();
        snapshot::write_local(&self.dir, self.st.height, text.as_bytes())
    }

    /// The text snapshot of the committed state with the window.
    pub fn snapshot_text(&self) -> String {
        let hist: Vec<(u64, &ValidatorSet)> = self.history.iter().map(|(h, s)| (*h, s.as_ref())).collect();
        snapshot::format(&self.net, &self.st, &hist, self.history_from)
    }

    /// The text snapshot without history (the built-in form).
    pub fn snapshot_text_no_history(&self) -> String {
        snapshot::format(&self.net, &self.st, &[], self.st.height)
    }
}

/// Compresses a text snapshot for embedding (zlib, miniz_oxide level 10).
pub fn pack_snapshot(text: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(text, 10)
}

/// The Fuji snapshot built into this crate (zlib of `snapshots/fuji.txt`).
pub fn fuji_snapshot() -> &'static [u8] {
    include_bytes!(concat!(env!("OUT_DIR"), "/fuji.snap.z"))
}

/// The mainnet snapshot built into this crate (zlib of `snapshots/mainnet.txt`).
pub fn mainnet_snapshot() -> &'static [u8] {
    include_bytes!(concat!(env!("OUT_DIR"), "/mainnet.snap.z"))
}
