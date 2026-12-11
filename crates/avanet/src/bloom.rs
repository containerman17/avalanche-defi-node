//! avalanchego's bloom filter (`utils/bloom`), used for the known-peers set
//! in Handshake and GetPeerList.
//!
//! Bytes: [num_hashes u8][seeds u64 BE x num_hashes][entries].
//! Key hash: first 8 bytes (BE) of SHA-256(key || salt).
//! Key of a peer IP: GossipID = SHA-256(node_id[20] || timestamp u64 BE ||
//! 12 zero bytes) (`utils/ips/claimed_ip_port.go`: the packer buffer is
//! ids.IDLen + 8 = 40 bytes, of which 28 are written).

pub const MIN_HASHES: usize = 1;
pub const MAX_HASHES: usize = 16;
const ROT: u32 = 17;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub seeds: Vec<u64>,
    pub entries: Vec<u8>,
    pub count: usize,
}

impl Filter {
    pub fn with_seeds(seeds: Vec<u64>, num_entries: usize) -> Filter {
        assert!(!seeds.is_empty() && seeds.len() <= MAX_HASHES && num_entries >= 1);
        Filter { seeds, entries: vec![0; num_entries], count: 0 }
    }

    /// New filter with random seeds.
    pub fn new(num_hashes: usize, num_entries: usize) -> Filter {
        let rng = ring::rand::SystemRandom::new();
        let mut seeds = Vec::with_capacity(num_hashes);
        for _ in 0..num_hashes {
            let b: [u8; 8] = ring::rand::generate(&rng).expect("rng").expose();
            seeds.push(u64::from_be_bytes(b));
        }
        Filter::with_seeds(seeds, num_entries)
    }

    /// Filter sized as the node sizes its known-IP filter
    /// (`network/ip_tracker.go` resetBloom: count = max(2 x tracked, 128), p = 0.001).
    pub fn for_count(count: usize) -> Filter {
        let (h, e) = optimal_parameters(count.max(128), 0.001);
        Filter::new(h, e)
    }

    pub fn add(&mut self, mut hash: u64) -> bool {
        let nbits = self.entries.len() as u64 * 8;
        let mut acc: u8 = 1;
        for &s in &self.seeds {
            hash = hash.rotate_left(ROT) ^ s;
            let idx = hash % nbits;
            let (byte, bit) = ((idx / 8) as usize, (idx % 8) as u32);
            acc &= self.entries[byte] >> bit;
            self.entries[byte] |= 1 << bit;
        }
        let added = acc == 0;
        if added {
            self.count += 1;
        }
        added
    }

    pub fn contains(&self, hash: u64) -> bool {
        contains(&self.seeds, &self.entries, hash)
    }

    pub fn marshal(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(1 + 8 * self.seeds.len() + self.entries.len());
        b.push(self.seeds.len() as u8);
        for s in &self.seeds {
            b.extend_from_slice(&s.to_be_bytes());
        }
        b.extend_from_slice(&self.entries);
        b
    }

    pub fn parse(b: &[u8]) -> Option<Filter> {
        let n = *b.first()? as usize;
        let off = 1 + 8 * n;
        if !(MIN_HASHES..=MAX_HASHES).contains(&n) || b.len() < off + 1 {
            return None;
        }
        let seeds = (0..n).map(|i| u64::from_be_bytes(b[1 + 8 * i..9 + 8 * i].try_into().unwrap())).collect();
        Some(Filter { seeds, entries: b[off..].to_vec(), count: 0 })
    }
}

fn contains(seeds: &[u64], entries: &[u8], mut hash: u64) -> bool {
    let nbits = entries.len() as u64 * 8;
    let mut acc: u8 = 1;
    for &s in seeds {
        if acc == 0 {
            break;
        }
        hash = hash.rotate_left(ROT) ^ s;
        let idx = hash % nbits;
        acc &= entries[(idx / 8) as usize] >> (idx % 8);
    }
    acc != 0
}

/// First 8 bytes (BE) of SHA-256(key || salt).
pub fn hash(key: &[u8], salt: &[u8]) -> u64 {
    let mut c = ring::digest::Context::new(&ring::digest::SHA256);
    c.update(key);
    c.update(salt);
    u64::from_be_bytes(c.finish().as_ref()[..8].try_into().unwrap())
}

/// GossipID of a signed peer IP.
pub fn gossip_id(node_id: &[u8; 20], timestamp: u64) -> [u8; 32] {
    let mut pre = [0u8; 40];
    pre[..20].copy_from_slice(node_id);
    pre[20..28].copy_from_slice(&timestamp.to_be_bytes());
    let mut o = [0u8; 32];
    o.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, &pre).as_ref());
    o
}

pub fn optimal_entries(count: usize, p: f64) -> usize {
    if count == 0 || p >= 1.0 {
        return 1;
    }
    let bits = -(count as f64) * p.ln() / (std::f64::consts::LN_2 * std::f64::consts::LN_2);
    (((bits + 7.0) / 8.0) as usize).max(1)
}

pub fn optimal_hashes(num_entries: usize, count: usize) -> usize {
    if num_entries < 1 {
        return MIN_HASHES;
    }
    if count == 0 {
        return MAX_HASHES;
    }
    let h = (num_entries as f64 * 8.0 * std::f64::consts::LN_2 / count as f64).ceil();
    if h >= MAX_HASHES as f64 {
        MAX_HASHES
    } else {
        (h as usize).max(MIN_HASHES)
    }
}

pub fn optimal_parameters(count: usize, p: f64) -> (usize, usize) {
    let e = optimal_entries(count, p);
    (optimal_hashes(e, count), e)
}

pub fn estimate_count(num_hashes: usize, num_entries: usize, p: f64) -> usize {
    let inv = 1.0 / num_hashes as f64;
    let bits = (num_entries * 8) as f64;
    let exp = 1.0 - p.powf(inv);
    (-exp.ln() * bits * inv).ceil() as usize
}
