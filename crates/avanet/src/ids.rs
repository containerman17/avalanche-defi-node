//! Node IDs and 32-byte IDs with avalanchego's CB58 text form.

use std::fmt;

/// 20-byte node ID: RIPEMD-160(SHA-256(staking certificate DER)).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct NodeId(pub [u8; 20]);

/// 32-byte ID (block ID, chain ID).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Id(pub [u8; 32]);

pub type ChainId = Id;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn checksum(b: &[u8]) -> [u8; 4] {
    let d = ring::digest::digest(&ring::digest::SHA256, b);
    let mut c = [0u8; 4];
    c.copy_from_slice(&d.as_ref()[28..32]);
    c
}

/// CB58: base58 of bytes || last 4 bytes of SHA-256(bytes).
pub fn cb58_encode(b: &[u8]) -> String {
    let mut v = b.to_vec();
    v.extend_from_slice(&checksum(b));
    base58_encode(&v)
}

pub fn cb58_decode(s: &str) -> Option<Vec<u8>> {
    let v = base58_decode(s)?;
    if v.len() < 4 {
        return None;
    }
    let (b, c) = v.split_at(v.len() - 4);
    (checksum(b) == c).then(|| b.to_vec())
}

fn base58_encode(b: &[u8]) -> String {
    let zeros = b.iter().take_while(|&&x| x == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(b.len() * 138 / 100 + 1);
    for &byte in &b[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut s = String::with_capacity(zeros + digits.len());
    s.extend(std::iter::repeat('1').take(zeros));
    s.extend(digits.iter().rev().map(|&d| ALPHABET[d as usize] as char));
    s
}

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.bytes().skip(zeros) {
        let mut carry = ALPHABET.iter().position(|&a| a == c)? as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

impl NodeId {
    pub fn parse(s: &str) -> Option<NodeId> {
        let b = cb58_decode(s.strip_prefix("NodeID-").unwrap_or(s))?;
        Some(NodeId(b.try_into().ok()?))
    }
    pub fn from_cert(der: &[u8]) -> NodeId {
        use ripemd::Digest;
        let h = ring::digest::digest(&ring::digest::SHA256, der);
        let r = ripemd::Ripemd160::digest(h.as_ref());
        NodeId(r.into())
    }
}

impl Id {
    pub fn parse(s: &str) -> Option<Id> {
        Some(Id(cb58_decode(s)?.try_into().ok()?))
    }
    pub fn from_slice(b: &[u8]) -> Option<Id> {
        Some(Id(b.try_into().ok()?))
    }
    /// SHA-256 of the bytes: the ID of a block given its bytes.
    pub fn of(bytes: &[u8]) -> Id {
        let mut o = [0u8; 32];
        o.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
        Id(o)
    }
    pub fn is_empty(&self) -> bool {
        self.0 == [0u8; 32]
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "NodeID-{}", cb58_encode(&self.0))
    }
}
impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&cb58_encode(&self.0))
    }
}
impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Mainnet C-Chain ID (`genesis/generate/checkpoints/main.go`, v1.15.3).
pub const MAINNET_C_CHAIN: &str = "2q9e4r6Mu3U68nU1fYjgbR6JvwrRx36CohpAX5UQxse55x1Q5";
/// Fuji C-Chain ID.
pub const FUJI_C_CHAIN: &str = "yH8D7ThNJkxmtkuv2jgBa4P1Rn3Qpr4pPr7QYNfcdoS6k6HWp";
