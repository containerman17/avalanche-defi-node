//! The P-Chain in normal operation: a second Snowman [`Engine`] over P
//! blocks, as a stock non-validator runs it. The VM half here:
//! - verify = the proposervm checks a stock node makes for a P-Chain block
//!   (`vms/proposervm/post_fork_block.go`, `post_fork_option.go`,
//!   `block.go` verifyPostForkChild at v1.15.3: time, P height, signature,
//!   slot proposer on the P-Chain ID) and then the inner block on a scratch
//!   copy of the P state with the processing ancestors applied (pchain
//!   applies validator changes and checks parent and height; it does not
//!   check tx signatures, fees or UTXOs as platformvm does);
//! - accept = apply to the P state; a failure there is a hard stop (the
//!   network accepted a block our P state cannot take).

use crate::follower::{hex, short, unhex32, CEnv};
use crate::pvm;
use avanet::{Event as NEv, Id, NodeId};
use snowman::engine::{Block as SBlock, Engine, Env};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

/// The signature check of a signed P block: signer node ID or an error.
/// Production: [`pvm::signer`]. A test may map throwaway signers to the
/// recorded Fuji validators (it cannot hold their staking keys).
pub type SignerFn = Arc<dyn Fn(&pvm::Env, &[u8; 32]) -> Result<Option<[u8; 20]>, String> + Send + Sync>;

pub const P_CHAIN: Id = Id([0; 32]);
const REQ_DEADLINE: Duration = Duration::from_secs(2);
const KEEP_BELOW: u64 = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PSt {
    Unverified,
    Verified,
    Accepted,
    Rejected,
}

/// One P block as the VM holds it (pvm envelope + inner).
pub struct PB {
    pub id: Id,
    pub parent: Id,
    pub height: u64,
    /// the envelope's time and P height (an option inherits its parent's)
    pub ts: u64,
    pub ph: u64,
    /// the Granite epoch (an option inherits its parent's)
    pub epoch: Option<(u64, u64, i64)>,
    pub signed: bool,
    pub option: bool,
    pub raw: Vec<u8>,
    pub inner: Vec<u8>,
    pub inner_id: [u8; 32],
    pub inner_parent: [u8; 32],
    pub st: PSt,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Get,
    Query,
}

pub enum Def {
    GetFailed(snowman::NodeId, u32),
    QueryFailed(snowman::NodeId, u32),
}

#[derive(Default)]
pub struct PState {
    pub blocks: HashMap<Id, PB>,
    reqs: HashMap<(NodeId, u32), Kind>,
    pub deferred: VecDeque<Def>,
    pub pref: Id,
    pub last_acc: (Id, u64),
    bad: HashMap<Id, String>,
    /// set when an accepted block does not apply: the follower stops
    pub fatal: Option<String>,
    pub accepted: u64,
    pub verify_fail: u64,
    pub rejected: u64,
    pub log: Vec<String>,
    /// None: [`pvm::signer`]
    pub signer: Option<SignerFn>,
}

/// Parses a P-Chain proposervm block (signed block or option) and its inner
/// block. `parent` gives ts and P height for an option.
pub fn parse_p(raw: Vec<u8>, parent: Option<&PB>) -> Result<PB, String> {
    let e = pvm::parse(&raw).ok_or("not a post-fork proposervm block")?;
    let ib = pchain::codec::parse_block(e.inner).map_err(|x| format!("inner P block: {x}"))?;
    let option = e.ty == 1;
    let (ts, ph, epoch) = if option { parent.map_or((0, 0, None), |p| (p.ts, p.ph, p.epoch)) } else { (e.ts, e.p_height, e.epoch.filter(|x| *x != (0, 0, 0))) };
    Ok(PB {
        id: Id(e.id),
        parent: Id(e.parent),
        height: ib.height,
        ts,
        ph,
        epoch,
        signed: !e.cert.is_empty(),
        option,
        inner: e.inner.to_vec(),
        inner_id: ib.id,
        inner_parent: ib.parent,
        raw,
        st: PSt::Unverified,
    })
}

impl PState {
    /// Holds `b`; for an option, ts and P height come from its parent.
    pub fn insert(&mut self, mut b: PB) -> SBlock {
        if b.option {
            if let Some(p) = self.blocks.get(&b.parent) {
                (b.ts, b.ph, b.epoch) = (p.ts, p.ph, p.epoch);
            }
        }
        let s = SBlock { id: snowman::Id(b.id.0), parent: snowman::Id(b.parent.0), height: b.height, size: b.raw.len() };
        self.blocks.entry(b.id).or_insert(b);
        s
    }

    pub fn sblock(&self, id: &Id) -> Option<SBlock> {
        self.blocks.get(id).map(|b| SBlock { id: snowman::Id(b.id.0), parent: snowman::Id(b.parent.0), height: b.height, size: b.raw.len() })
    }

    pub fn take_req(&mut self, from: NodeId, req: u32) -> Option<bool> {
        self.reqs.remove(&(from, req)).map(|k| k == Kind::Get)
    }

    pub fn owns_req(&self, from: NodeId, req: u32) -> bool {
        self.reqs.contains_key(&(from, req))
    }
}

/// The engine's world for the P-Chain: P blocks here, the network, the
/// validator set and the P state in [`CEnv`].
pub struct PEnv<'a> {
    pub c: &'a mut CEnv,
    pub p: &'a mut PState,
}

impl PEnv<'_> {
    fn check(&mut self, id: &Id) -> Result<(), String> {
        if let Some(e) = self.p.bad.get(id) {
            return Err(format!("known bad: {e}"));
        }
        let b = self.p.blocks.get(id).ok_or("unknown block")?;
        let p = self.p.blocks.get(&b.parent).ok_or("parent not held")?;
        if !matches!(p.st, PSt::Verified | PSt::Accepted) {
            return Err("parent not verified".into());
        }
        if b.height != p.height + 1 || b.inner_parent != p.inner_id {
            return Err("inner parent or height does not follow the parent".into());
        }
        if b.option {
            // post_fork_option.go: Timestamp and PChainHeight are the parent's,
            // read when needed (an option fetched before its parent got none)
            let m = (p.ts, p.ph, p.epoch);
            let x = self.p.blocks.get_mut(id).unwrap();
            (x.ts, x.ph, x.epoch) = m;
        }
        let b = &self.p.blocks[id];
        let p = &self.p.blocks[&b.parent];
        let pc = &self.c.pc;
        // an option (post_fork_option.go) has no envelope checks of its own;
        // that its parent is a proposal block is checked by the inner apply below
        if !b.option {
            // block.go verifyPostForkChild
            if b.ph < p.ph {
                return Err("P height below the parent's".into());
            }
            if b.ph > pc.height() {
                return Err(format!("P height {} not reached (ours {})", b.ph, pc.height()));
            }
            if b.ts < p.ts {
                return Err("time before the parent's".into());
            }
            if b.ts > avanet::now_ns() / 1_000_000_000 + 10 {
                return Err("time too far ahead".into());
            }
            let want = pvm::expected_epoch_on(self.c.network.granite(), p.ph, p.epoch, p.ts, b.ts);
            if b.epoch != want {
                let m = format!("epoch {:?} is not the expected {want:?}", b.epoch);
                self.p.bad.insert(*id, m.clone());
                return Err(m);
            }
            let e = pvm::parse(&b.raw).ok_or("parse")?;
            let r = match &self.p.signer {
                Some(f) => f(&e, &P_CHAIN.0),
                None => pvm::signer(&e, &P_CHAIN.0),
            };
            let signer = match r {
                Ok(s) => s,
                Err(x) => {
                    self.p.bad.insert(*id, x.clone());
                    return Err(x);
                }
            };
            let slot = pvm::slot(p.ts, b.ts);
            match (signer, pc.proposer(P_CHAIN.0, p.ph, b.height, slot)) {
                (Some(s), Some(x)) if s == x.0 => {}
                (Some(s), Some(x)) => {
                    let m = format!("signer {} is not the slot {slot} proposer {}", NodeId(s), NodeId(x.0));
                    self.p.bad.insert(*id, m.clone());
                    return Err(m);
                }
                (None, _) => return Err("unsigned block".into()),
                (Some(_), None) => return Err(format!("no proposer known for P height {}", p.ph)),
            }
        }
        // the inner block on a scratch P state: processing ancestors first
        let mut chain = vec![*id];
        let mut cur = b.parent;
        while cur != self.p.last_acc.0 {
            let x = self.p.blocks.get(&cur).ok_or("processing ancestor missing")?;
            if x.st == PSt::Accepted {
                return Err("branches off below the last accepted block".into());
            }
            chain.push(cur);
            cur = x.parent;
        }
        let mut scratch = pc.clone();
        for i in chain.iter().rev() {
            if let Err(e) = scratch.apply(&self.p.blocks[i].inner) {
                let m = format!("inner block does not apply: {e}");
                if i == id {
                    self.p.bad.insert(*id, m.clone());
                }
                return Err(m);
            }
        }
        Ok(())
    }

    fn request(&mut self, to: NodeId, req: u32, kind: Kind, id: Id, height: u64) -> bool {
        let t = match kind {
            Kind::Get => self.c.net().get(to, P_CHAIN, req, REQ_DEADLINE, id),
            Kind::Query => self.c.net().pull_query(to, P_CHAIN, req, REQ_DEADLINE, id, height),
        };
        if t == 0 {
            return false;
        }
        self.p.reqs.insert((to, req), kind);
        true
    }

    fn prune(&mut self) {
        let lo = self.p.last_acc.1.saturating_sub(KEEP_BELOW);
        let la = self.p.last_acc.0;
        self.p.blocks.retain(|id, b| (b.height >= lo && b.st != PSt::Rejected) || *id == la);
    }
}

impl Env for PEnv<'_> {
    fn get_block(&mut self, id: &snowman::Id) -> Option<SBlock> {
        let b = self.p.blocks.get(&Id(id.0))?;
        matches!(b.st, PSt::Verified | PSt::Accepted).then(|| SBlock { id: *id, parent: snowman::Id(b.parent.0), height: b.height, size: b.raw.len() })
    }
    fn verify(&mut self, blk: &SBlock) -> bool {
        let id = Id(blk.id.0);
        match self.check(&id) {
            Ok(()) => {
                if let Some(b) = self.p.blocks.get_mut(&id) {
                    b.st = PSt::Verified;
                }
                true
            }
            Err(e) => {
                self.p.verify_fail += 1;
                self.p.log.push(format!("P VERIFY FAIL {} {}: {e}", blk.height, short(&id)));
                false
            }
        }
    }
    fn accept(&mut self, id: &snowman::Id) {
        let id = Id(id.0);
        let Some(b) = self.p.blocks.get_mut(&id) else { return };
        b.st = PSt::Accepted;
        match self.c.pc.apply(&b.inner) {
            Ok(h) => {
                self.p.last_acc = (id, h);
                self.p.accepted += 1;
                self.p.log.push(format!("PCHAIN height {h} {} accepted (Snowman) at_ns {}", short(&id), buddy::clock::wall_ns()));
            }
            Err(e) => self.p.fatal = Some(format!("accepted P block {} {} does not apply: {e}", b.height, short(&id))),
        }
        self.prune();
    }
    fn reject(&mut self, id: &snowman::Id) {
        self.p.rejected += 1;
        self.p.log.push(format!("P REJECT {}", short(&Id(id.0))));
        if let Some(b) = self.p.blocks.get_mut(&Id(id.0)) {
            b.st = PSt::Rejected;
        }
    }
    fn set_preference(&mut self, id: &snowman::Id) {
        self.p.pref = Id(id.0);
    }
    fn send_get(&mut self, to: &snowman::NodeId, request_id: u32, block_id: &snowman::Id) {
        if !self.request(NodeId(to.0), request_id, Kind::Get, Id(block_id.0), 0) {
            self.p.deferred.push_back(Def::GetFailed(*to, request_id));
        }
    }
    fn send_pull_query(&mut self, to: &[snowman::NodeId], request_id: u32, block_id: &snowman::Id, requested_height: u64) {
        for n in to {
            if !self.request(NodeId(n.0), request_id, Kind::Query, Id(block_id.0), requested_height) {
                self.p.deferred.push_back(Def::QueryFailed(*n, request_id));
            }
        }
    }
    fn sample(&mut self, k: usize) -> Option<Vec<snowman::NodeId>> {
        self.c.sample(k)
    }
    fn connected_percent(&self) -> f64 {
        self.c.connected_percent()
    }
    fn sample_connected_validator(&mut self) -> Option<snowman::NodeId> {
        self.c.sample_connected_validator()
    }
}

/// One P-Chain message in normal operation, handed to the P engine
/// (Chits, Put, Failed, and a peer's Get answered from the held blocks).
pub fn on_event(e: &mut Engine, c: &mut CEnv, p: &mut PState, ev: NEv) {
    match ev {
        NEv::Chits { from, req_id, preferred_at_height, accepted, accepted_height, .. } => {
            if p.take_req(from, req_id).is_none() {
                return;
            }
            let mut pe = PEnv { c, p };
            if preferred_at_height.is_empty() || accepted.is_empty() {
                e.query_failed(&mut pe, snowman::NodeId(from.0), req_id);
            } else {
                e.chits(&mut pe, snowman::NodeId(from.0), req_id, snowman::Id(preferred_at_height.0), snowman::Id(accepted.0), accepted_height);
            }
        }
        NEv::Put { from, req_id, block, .. } => {
            if p.take_req(from, req_id).is_none() {
                return;
            }
            let sb = match pvm::parse(&block).map(|x| Id(x.id)) {
                Some(id) if p.blocks.contains_key(&id) => p.sblock(&id),
                _ => {
                    let parent = pvm::parse(&block).and_then(|x| p.blocks.get(&Id(x.parent)));
                    match parse_p(block.clone(), parent) {
                        Ok(b) => Some(p.insert(b)),
                        Err(x) => {
                            p.log.push(format!("P PARSE FAIL from {from}: {x}"));
                            None
                        }
                    }
                }
            };
            e.put(&mut PEnv { c, p }, snowman::NodeId(from.0), req_id, sb);
        }
        NEv::Failed { from, req_id, .. } => {
            let mut pe = PEnv { c, p };
            match pe.p.take_req(from, req_id) {
                Some(true) => e.get_failed(&mut pe, snowman::NodeId(from.0), req_id),
                Some(false) => e.query_failed(&mut pe, snowman::NodeId(from.0), req_id),
                None => {}
            }
        }
        NEv::Get { from, req_id, container_id, .. } => {
            if let Some(b) = p.blocks.get(&container_id).filter(|b| matches!(b.st, PSt::Verified | PSt::Accepted) && !b.raw.is_empty()) {
                let _ = c.net().put(from, P_CHAIN, req_id, &b.raw);
            }
        }
        _ => {}
    }
    drain_deferred(e, c, p);
}

/// Requests that could not be sent fail at once (as a closed connection does).
pub fn drain_deferred(e: &mut Engine, c: &mut CEnv, p: &mut PState) {
    while let Some(d) = p.deferred.pop_front() {
        let mut pe = PEnv { c, p };
        match d {
            Def::GetFailed(n, r) => e.get_failed(&mut pe, n, r),
            Def::QueryFailed(n, r) => e.query_failed(&mut pe, n, r),
        }
    }
}

/// `p-tip.txt` (height, pvm id, inner id, time, P height and epoch of the
/// envelope; an option's are inherited), written with each P save: the last
/// accepted P block for a restart (stock keeps it in its block store).
pub fn write_p_tip(dir: &std::path::Path, b: &PB) -> std::io::Result<()> {
    std::fs::write(dir.join("p-tip.txt"), p_tip_text(b))
}

/// The line of `p-tip.txt` for `b`.
pub fn p_tip_text(b: &PB) -> String {
    let ep = b.epoch.map_or("- - -".to_string(), |e| format!("{} {} {}", e.0, e.1, e.2));
    format!("{} {} {} {} {} {ep}\n", b.height, hex(&b.id.0), hex(&b.inner_id), b.ts, b.ph)
}

/// The block of `p-tip.txt`; None if it is not for `height`.
pub fn read_p_tip(dir: &std::path::Path, height: u64) -> Option<PB> {
    let t = std::fs::read_to_string(dir.join("p-tip.txt")).ok()?;
    let f: Vec<&str> = t.split_whitespace().collect();
    if f.len() != 8 || f[0].parse::<u64>().ok()? != height {
        return None;
    }
    Some(PB {
        id: Id(unhex32(f[1])?),
        parent: Id([0; 32]),
        height,
        ts: f[3].parse().ok()?,
        ph: f[4].parse().ok()?,
        epoch: if f[5] == "-" { None } else { Some((f[5].parse().ok()?, f[6].parse().ok()?, f[7].parse().ok()?)) },
        signed: true,
        option: false,
        raw: vec![],
        inner: vec![],
        inner_id: unhex32(f[2])?,
        inner_parent: [0; 32],
        st: PSt::Accepted,
    })
}
