//! Synthetic state and write streams for tests, the oracles and a timing harness.

use crate::keccak::keccak256;
use crate::snapshot::{SnapHeader, SnapWriter};
use crate::types::*;
use crate::writes::{AccountWrite, AcctChange, BlockWrites};
use std::collections::BTreeMap;
use std::path::Path;

pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
    pub fn h256(&mut self) -> H256 {
        let mut b = [0u8; 32];
        for c in b.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_le_bytes());
        }
        b
    }
    pub fn value(&mut self) -> H256 {
        let mut v = [0u8; 32];
        let n = [1usize, 1, 2, 4, 8, 20, 32][self.below(7) as usize];
        for i in 32 - n..32 {
            v[i] = self.next() as u8;
        }
        if v[32 - n] == 0 {
            v[32 - n] = 1;
        }
        v
    }
}

/// The plain state model: what the store must hold.
#[derive(Clone, Default)]
pub struct Model {
    pub accts: BTreeMap<H256, (Account, BTreeMap<H256, H256>)>,
    pub codes: BTreeMap<H256, Vec<u8>>,
}

impl Model {
    pub fn apply(&mut self, w: &BlockWrites) {
        for a in &w.accounts {
            match &a.change {
                AcctChange::Delete => {
                    self.accts.remove(&a.key);
                    continue;
                }
                AcctChange::Set(x) => {
                    let e = self.accts.entry(a.key).or_insert((*x, BTreeMap::new()));
                    e.0 = *x;
                }
                AcctChange::None => {}
            }
            let Some(e) = self.accts.get_mut(&a.key) else { continue };
            if a.wipe_storage {
                e.1.clear();
            }
            for (k, v) in &a.slots {
                if *v == [0; 32] {
                    e.1.remove(k);
                } else {
                    e.1.insert(*k, *v);
                }
            }
        }
        for (h, c) in &w.codes {
            self.codes.insert(*h, c.clone());
        }
    }

    /// Storage root with the store's hasher (for writing snapshots).
    pub fn storage_root(slots: &BTreeMap<H256, H256>) -> H256 {
        let keys: Vec<H256> = slots.keys().copied().collect();
        let vals: Vec<Vec<u8>> = slots.values().map(|v| {
            let mut b = Vec::new();
            storage_leaf(&mut b, v);
            b
        }).collect();
        let vs: Vec<&[u8]> = vals.iter().map(|v| &v[..]).collect();
        crate::node::root_of(&keys, &vs)
    }

    pub fn state_root(&self, five: bool) -> H256 {
        let keys: Vec<H256> = self.accts.keys().copied().collect();
        let vals: Vec<Vec<u8>> = self.accts.values().map(|(a, s)| {
            let mut b = Vec::new();
            account_leaf(&mut b, a, &Self::storage_root(s), five);
            b
        }).collect();
        let vs: Vec<&[u8]> = vals.iter().map(|v| &v[..]).collect();
        crate::node::root_of(&keys, &vs)
    }

    pub fn write_snapshot(&self, path: &Path, five: bool, height: u64) -> Result<SnapHeader> {
        let h = SnapHeader {
            five_fields: five,
            network_id: 1,
            evm_chain_id: 43114,
            exec_height: height,
            exec_block_hash: keccak256(&height.to_le_bytes()),
            state_root: self.state_root(five),
            header_height: height + 1,
            header_hash: keccak256(&(height + 1).to_le_bytes()),
            ..Default::default()
        };
        let mut w = SnapWriter::create(path, h)?;
        for (k, (a, s)) in &self.accts {
            w.account(k, a, &Self::storage_root(s))?;
            for (sk, sv) in s {
                w.slot(sk, sv)?;
            }
        }
        for (h, c) in &self.codes {
            w.code(h, c)?;
        }
        w.finish()
    }
}

/// Generator knobs.
#[derive(Clone)]
pub struct GenCfg {
    pub writes_per_block: u64,
    pub slots_per_contract_write: u64,
    /// a hot contract gets this many new slots per block (grows into a cut trie and past OVER)
    pub hot_new_slots: u64,
    pub delete_pct: u64,
    pub resurrect_pct: u64,
    /// new accounts per block whose keys share the first byte 0xcd (account trie re-cut)
    pub hot_new_accounts: u64,
    /// keys are keccak of recorded preimages (20 B addresses, 32 B slot keys), for drivers that
    /// write by address (the Go flatstore through libevm's StateDB); multicoin stays false
    pub preimages: bool,
}

impl Default for GenCfg {
    fn default() -> Self {
        GenCfg { writes_per_block: 40, slots_per_contract_write: 4, hot_new_slots: 30, delete_pct: 3, resurrect_pct: 30, hot_new_accounts: 0, preimages: false }
    }
}

pub struct Gen {
    pub rng: Rng,
    pub cfg: GenCfg,
    dead: Vec<H256>,
    hot: H256,
    /// hashed key -> preimage (only with cfg.preimages)
    pub pre: BTreeMap<H256, Vec<u8>>,
}

fn acct(rng: &mut Rng, code: Option<H256>, mc: bool) -> Account {
    let mut b = [0u8; 32];
    let n = 1 + rng.below(12) as usize;
    for i in 32 - n..32 {
        b[i] = rng.next() as u8;
    }
    Account { nonce: rng.below(1000), balance: b, code_hash: code.unwrap_or(EMPTY_CODE), multicoin: rng.chance(5) && mc }
}

impl Gen {
    pub fn new(seed: u64, cfg: GenCfg) -> Gen {
        Gen { rng: Rng(seed | 1), cfg, dead: Vec::new(), hot: [0; 32], pre: BTreeMap::new() }
    }

    /// A new key: random, or keccak of a random preimage of n bytes (recorded). With a prefix the
    /// key's first byte is forced (preimages: ground until the hash has it).
    fn key(&mut self, n: usize, prefix: Option<u8>) -> H256 {
        if !self.cfg.preimages {
            let mut k = self.rng.h256();
            if let Some(p) = prefix {
                k[0] = p;
            }
            return k;
        }
        loop {
            let mut p = self.rng.h256();
            if n == 32 {
                // C-Chain StateDB normalizes slot keys (bit 0 of byte 0 is the multicoin asset
                // flag, libevm extstate): keep it clear so SetState writes this exact key
                p[0] &= 0xfe;
            }
            let k = keccak256(&p[..n]);
            if prefix.map_or(true, |x| k[0] == x) {
                self.pre.insert(k, p[..n].to_vec());
                return k;
            }
        }
    }
    fn acct_key(&mut self, prefix: Option<u8>) -> H256 {
        self.key(20, prefix)
    }
    fn slot_key(&mut self, prefix: Option<u8>) -> H256 {
        self.key(32, prefix)
    }
    fn mc(&self) -> bool {
        !self.cfg.preimages
    }

    /// The preimage file: per key [32 hash][u8 len][preimage], sorted by hash.
    pub fn write_preimages(&self, path: &Path) -> std::io::Result<()> {
        let mut b = Vec::with_capacity(self.pre.len() * 60);
        for (k, p) in &self.pre {
            b.extend_from_slice(k);
            b.push(p.len() as u8);
            b.extend_from_slice(p);
        }
        std::fs::write(path, b)
    }

    /// An initial state: n accounts, a fifth of them contracts with 0..2*avg slots, plus
    /// `big` contracts with `big_slots` slots each.
    pub fn initial(&mut self, n: u64, avg_slots: u64, big: u64, big_slots: u64) -> Model {
        let mut m = Model::default();
        for i in 0..n + big {
            let k = self.acct_key(None);
            let contract = i >= n || self.rng.chance(20);
            let code = if contract {
                let c: Vec<u8> = (0..1 + self.rng.below(300)).map(|_| self.rng.next() as u8).collect();
                let h = keccak256(&c);
                m.codes.insert(h, c);
                Some(h)
            } else {
                None
            };
            let mc = self.mc();
            let a = acct(&mut self.rng, code, mc);
            let ns = if i >= n { big_slots } else if contract { self.rng.below(2 * avg_slots + 1) } else { 0 };
            let mut s = BTreeMap::new();
            for _ in 0..ns {
                let sk = self.slot_key(None);
                s.insert(sk, self.rng.value());
            }
            m.accts.insert(k, (a, s));
            if i == n {
                self.hot = k;
            }
        }
        if big == 0 {
            self.hot = *m.accts.keys().next().unwrap_or(&[0; 32]);
        }
        m
    }

    pub fn block(&mut self, m: &Model, height: u64) -> BlockWrites {
        let mut w = BlockWrites { height, block_hash: keccak256(&height.to_be_bytes()), ..Default::default() };
        let keys: Vec<&H256> = m.accts.keys().collect();
        let mut used = std::collections::BTreeSet::new();
        for _ in 0..self.cfg.writes_per_block {
            let r = self.rng.below(100);
            if r < 8 || keys.is_empty() {
                // new account, sometimes a contract with code and slots
                let k = self.acct_key(None);
                if !used.insert(k) {
                    continue;
                }
                let mut code = None;
                if self.rng.chance(40) {
                    let c: Vec<u8> = (0..1 + self.rng.below(200)).map(|_| self.rng.next() as u8).collect();
                    let h = keccak256(&c);
                    w.codes.push((h, c));
                    code = Some(h);
                }
                let mc = self.mc();
                let mut aw = AccountWrite { key: k, change: AcctChange::Set(acct(&mut self.rng, code, mc)), wipe_storage: false, slots: vec![] };
                if code.is_some() {
                    for _ in 0..self.rng.below(10) {
                        let sk = self.slot_key(None);
                        aw.slots.push((sk, self.rng.value()));
                    }
                }
                w.accounts.push(aw);
                continue;
            }
            if r < 8 + self.cfg.delete_pct {
                let k = *keys[self.rng.below(keys.len() as u64) as usize];
                if *&k == self.hot || !used.insert(k) {
                    continue;
                }
                w.accounts.push(AccountWrite { key: k, change: AcctChange::Delete, wipe_storage: false, slots: vec![] });
                self.dead.push(k);
                continue;
            }
            if r < 8 + self.cfg.delete_pct + 2 && !self.dead.is_empty() && self.rng.chance(self.cfg.resurrect_pct) {
                // resurrection: re-created over a destroyed account, old storage dropped
                let i = self.rng.below(self.dead.len() as u64) as usize;
                let k = self.dead.swap_remove(i);
                if !used.insert(k) || m.accts.contains_key(&k) {
                    continue;
                }
                let mc = self.mc();
                let mut aw = AccountWrite { key: k, change: AcctChange::Set(acct(&mut self.rng, None, mc)), wipe_storage: true, slots: vec![] };
                for _ in 0..self.rng.below(6) {
                    let sk = self.slot_key(None);
                    aw.slots.push((sk, self.rng.value()));
                }
                w.accounts.push(aw);
                continue;
            }
            let k = *keys[self.rng.below(keys.len() as u64) as usize];
            if !used.insert(k) {
                continue;
            }
            let (a, s) = &m.accts[&k];
            let mut na = *a;
            let change = if self.rng.chance(60) {
                na.nonce += 1;
                na.balance[31] = na.balance[31].wrapping_add(1);
                AcctChange::Set(na)
            } else {
                AcctChange::None
            };
            let mut aw = AccountWrite { key: k, change, wipe_storage: false, slots: vec![] };
            if a.code_hash != EMPTY_CODE {
                let sk: Vec<&H256> = s.keys().collect();
                for _ in 0..self.rng.below(2 * self.cfg.slots_per_contract_write + 1) {
                    let x = self.rng.below(100);
                    let slot = if x < 50 && !sk.is_empty() { *sk[self.rng.below(sk.len() as u64) as usize] } else { self.slot_key(None) };
                    let v = if x < 15 { [0u8; 32] } else { self.rng.value() };
                    if !aw.slots.iter().any(|(q, _)| *q == slot) {
                        aw.slots.push((slot, v));
                    }
                }
                // sometimes empty the whole storage slot by slot
                if self.rng.chance(1) && s.len() < 50 {
                    aw.slots = s.keys().map(|k| (*k, [0; 32])).collect();
                }
            }
            if matches!(aw.change, AcctChange::None) && aw.slots.is_empty() {
                continue;
            }
            w.accounts.push(aw);
        }
        for _ in 0..self.cfg.hot_new_accounts {
            let k = self.acct_key(Some(0xcd));
            if used.insert(k) && !m.accts.contains_key(&k) {
                let mc = self.mc();
                w.accounts.push(AccountWrite { key: k, change: AcctChange::Set(acct(&mut self.rng, None, mc)), wipe_storage: false, slots: vec![] });
            }
        }
        // the hot contract grows
        if self.cfg.hot_new_slots > 0 && m.accts.contains_key(&self.hot) && !used.contains(&self.hot) {
            let mut aw = AccountWrite { key: self.hot, change: AcctChange::None, wipe_storage: false, slots: vec![] };
            // cluster the new keys under one prefix so a single cut overflows
            for _ in 0..self.cfg.hot_new_slots {
                let pre = if self.rng.chance(70) { Some(0xab) } else { None };
                let k = self.slot_key(pre);
                aw.slots.push((k, self.rng.value()));
            }
            aw.slots.sort();
            aw.slots.dedup_by(|a, b| a.0 == b.0);
            w.accounts.push(aw);
        }
        w
    }
}
