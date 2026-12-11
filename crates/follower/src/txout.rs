//! Transaction out (port of the Go buddy's txout.go):
//! one AppGossip on the eth tx gossip handler to the next proposers.
//!
//! App bytes = p2p.ProtocolPrefix(TxGossipHandlerID = 0) || PushGossip
//! {gossip (field 1) repeated}; each entry is rlp.EncodeToBytes(tx): the raw
//! bytes for a legacy tx, the raw bytes as an RLP string for a typed tx.

/// The gossip entry of a raw signed tx (txQuick's envelope check: a legacy
/// RLP list, or type 0x01..0x7f + an RLP list, spanning `raw` exactly).
pub fn gossip_entry(raw: &[u8]) -> Option<Vec<u8>> {
    let first = *raw.first()?;
    let body = if first < 0x80 {
        if first == 0 {
            return None;
        }
        &raw[1..]
    } else {
        raw
    };
    let (len, hl) = rlp_list_len(body)?;
    if hl + len != body.len() {
        return None;
    }
    if first >= 0x80 {
        return Some(raw.to_vec());
    }
    let mut e = Vec::with_capacity(raw.len() + 9);
    let n = raw.len();
    if n < 56 {
        e.push(0x80 + n as u8);
    } else {
        let be = (n as u64).to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        e.push(0xb7 + (8 - skip) as u8);
        e.extend_from_slice(&be[skip..]);
    }
    e.extend_from_slice(raw);
    Some(e)
}

/// (payload length, header length) of an RLP list at the start of `b`.
fn rlp_list_len(b: &[u8]) -> Option<(usize, usize)> {
    let f = *b.first()?;
    match f {
        0xc0..=0xf7 => Some(((f - 0xc0) as usize, 1)),
        0xf8..=0xff => {
            let ll = (f - 0xf7) as usize;
            let lb = b.get(1..1 + ll)?;
            if lb[0] == 0 {
                return None;
            }
            let mut n = 0usize;
            for x in lb {
                n = n.checked_mul(256)? + *x as usize;
            }
            if n < 56 {
                return None;
            }
            Some((n, 1 + ll))
        }
        _ => None,
    }
}

fn put_uvarint(b: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        b.push((v as u8) | 0x80);
        v >>= 7;
    }
    b.push(v as u8);
}

/// ProtocolPrefix(TxGossipHandlerID) || PushGossip{gossip: entries}.
pub fn app_bytes(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0x00];
    for e in entries {
        b.push(0x0a);
        put_uvarint(&mut b, e.len() as u64);
        b.extend_from_slice(e);
    }
    b
}

/// keccak256(raw), the tx hash.
pub fn tx_hash(raw: &[u8]) -> [u8; 32] {
    alloy_primitives::keccak256(raw).0
}
