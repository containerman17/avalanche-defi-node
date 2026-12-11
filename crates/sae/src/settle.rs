//! The SAE root mapping (vms/saevm/sae/block_builder.go, v1.15.3): a header
//! carries the post-execution state root of its settled block
//! (`hdr.Root = lastSettled.PostExecutionStateRoot()`, line 236) and the
//! receipts root and bloom of every block settled since its parent
//! settled (`blocks.Range(parent.LastSettled(), lastSettled)`, lines
//! 343-346), with the settled block's gas clock in the marker (350-356).
//! A synchronous (pre-SAE) block settles itself (hook.Settled{} = Self).

use crate::header::CHeader;

/// The block whose post-execution state root `h.root` is: the settled
/// height, or `h` itself for a synchronous block.
pub fn root_owner(h: &CHeader) -> u64 {
    let s = h.settled();
    if s.is_synchronous() {
        h.number
    } else {
        s.height
    }
}

/// The last block settled as of `h` (its LastSettled).
pub fn last_settled(h: &CHeader) -> u64 {
    root_owner(h)
}

/// The heights whose receipts `h.receipt_hash` / `h.bloom` cover, in order:
/// (last_settled(parent), last_settled(h)]. A synchronous `h` covers only
/// itself. Empty when the header settles nothing new.
pub fn receipt_range(parent: &CHeader, h: &CHeader) -> std::ops::RangeInclusive<u64> {
    if h.settled().is_synchronous() {
        return h.number..=h.number;
    }
    (last_settled(parent) + 1)..=last_settled(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(number: u64, settled: u64) -> CHeader {
        CHeader { number, settled_height: Some(settled), settled_gas_unix: Some(1), settled_gas_numerator: Some(0), settled_excess: Some(0), ..Default::default() }
    }

    #[test]
    fn mapping() {
        let sync = CHeader { number: 100, ..Default::default() };
        assert_eq!(root_owner(&sync), 100);
        assert_eq!(receipt_range(&hdr(99, 0), &sync), 100..=100);
        // The first SAE block after a synchronous parent settles nothing new
        // or the parent's successors only.
        let a = hdr(101, 100);
        assert_eq!(root_owner(&a), 100);
        assert!(receipt_range(&sync, &a).is_empty());
        let b = hdr(102, 101);
        assert_eq!(receipt_range(&a, &b), 101..=101);
        // A header that jumps three settled blocks covers all three.
        let c = hdr(103, 104 - 0);
        let c = CHeader { number: 107, ..c };
        assert_eq!(receipt_range(&b, &c), 102..=104);
        // A header that settles nothing new.
        let d = hdr(108, 104);
        assert!(receipt_range(&c, &d).is_empty());
    }

    /// Fuji 0x3ad7a8e (recorded 2026-11-27) carries the root of 0x3ad7a89.
    #[test]
    fn fuji_owner() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../testdata/fuji_3ad7a8e.json")).unwrap();
        let h = CHeader::from_json(&v).unwrap();
        assert_eq!(root_owner(&h), 0x3ad7a89);
    }
}
