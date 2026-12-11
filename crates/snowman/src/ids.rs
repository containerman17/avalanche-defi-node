//! 32-byte block IDs and 20-byte node IDs, with the bit helpers of
//! `ids/id.go` and `ids/bits.go`.

use std::fmt;

pub const NUM_BITS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Id(pub [u8; 32]);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct NodeId(pub [u8; 20]);

impl Id {
    pub const EMPTY: Id = Id([0; 32]);

    /// `ids.ID.Bit`: bit `i`, counting from the least significant bit of byte 0.
    #[inline]
    pub fn bit(&self, i: usize) -> usize {
        ((self.0[i / 8] >> (i % 8)) & 1) as usize
    }
}

/// `ids.EqualSubset`: true when bits `[start, stop)` of both IDs are equal.
/// A `stop` above 256 returns false, an empty range returns true.
pub fn equal_subset(start: usize, stop: usize, a: &Id, b: &Id) -> bool {
    if stop == 0 || start >= stop {
        return true;
    }
    if stop > NUM_BITS {
        return false;
    }
    (start..stop).all(|i| a.bit(i) == b.bit(i))
}

/// `ids.FirstDifferenceSubset`: the first index in `[start, stop)` where the
/// bits differ.
pub fn first_difference_subset(start: usize, stop: usize, a: &Id, b: &Id) -> Option<usize> {
    if stop == 0 || start >= stop || stop > NUM_BITS {
        return None;
    }
    (start..stop).find(|&i| a.bit(i) != b.bit(i))
}

fn hex(b: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for x in b {
        write!(f, "{x:02x}")?;
    }
    Ok(())
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(&self.0[..6], f)
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(&self.0[..6], f)
    }
}

impl Id {
    pub fn from_hex(s: &str) -> Option<Id> {
        let s = s.as_bytes();
        if s.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            let h = (s[2 * i] as char).to_digit(16)?;
            let l = (s[2 * i + 1] as char).to_digit(16)?;
            *o = (h * 16 + l) as u8;
        }
        Some(Id(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_match_go() {
        // ids/bits_test.go TestEqualSubsetEarlyStop / TestFirstDifferenceSubset cases.
        let mut a = Id::EMPTY;
        let mut b = Id::EMPTY;
        a.0[0] = 0x0f;
        b.0[0] = 0x8f;
        assert!(equal_subset(0, 7, &a, &b));
        assert!(!equal_subset(0, 8, &a, &b));
        assert_eq!(first_difference_subset(0, 8, &a, &b), Some(7));
        assert_eq!(first_difference_subset(0, 7, &a, &b), None);
        assert!(!equal_subset(0, 257, &a, &a));
        assert!(equal_subset(5, 5, &a, &b));
        a.0[31] = 0x80;
        assert_eq!(first_difference_subset(8, 256, &a, &b), Some(255));
        assert_eq!(a.bit(255), 1);
        assert_eq!(a.bit(0), 1);
        assert_eq!(b.bit(7), 1);
    }
}
