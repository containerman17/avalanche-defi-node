//! The little RLP the trie needs.

/// Appends the header of a string or list whose payload is `len` bytes.
pub fn put_header(out: &mut Vec<u8>, list: bool, len: usize) {
    let base = if list { 0xc0 } else { 0x80 };
    if len < 56 {
        out.push(base + len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let skip = be.iter().position(|&x| x != 0).unwrap();
        out.push(base + 0x37 + (8 - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
}

/// Appends the RLP string of `s`.
pub fn put_bytes(out: &mut Vec<u8>, s: &[u8]) {
    if s.len() == 1 && s[0] < 0x80 {
        out.push(s[0]);
    } else {
        put_header(out, false, s.len());
        out.extend_from_slice(s);
    }
}

/// Appends the RLP of an unsigned integer: minimal big-endian bytes.
pub fn put_u64(out: &mut Vec<u8>, v: u64) {
    let be = v.to_be_bytes();
    let skip = (v.leading_zeros() / 8) as usize;
    put_bytes(out, &be[skip..]);
}

/// Wraps the payload `out[start..]` into a list in place.
pub fn wrap_list(out: &mut Vec<u8>, start: usize) {
    let len = out.len() - start;
    let mut h = Vec::with_capacity(9);
    put_header(&mut h, true, len);
    out.splice(start..start, h);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn basics() {
        let mut v = vec![];
        put_bytes(&mut v, b"");
        put_bytes(&mut v, b"\x7f");
        put_bytes(&mut v, b"\x80");
        assert_eq!(v, [0x80, 0x7f, 0x81, 0x80]);
        let mut v = vec![];
        put_u64(&mut v, 0);
        put_u64(&mut v, 256);
        assert_eq!(v, [0x80, 0x82, 1, 0]);
        let mut v = vec![1u8; 60];
        wrap_list(&mut v, 0);
        assert_eq!(&v[..2], &[0xf8, 60]);
    }
}
