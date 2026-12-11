//! The proposervm envelope (avalanchego v1.15.3 `vms/proposervm/block`):
//! linearcodec, u16 codec version 0, u32 type (0 statelessBlock, 1 option,
//! 2 statelessGraniteBlock), big-endian ints, u32-length byte slices.
//!
//! Signed block: parent 32, timestamp i64 (s), P height u64, cert, inner,
//! [Granite: epoch P height u64, number u64, start time i64], signature.
//! ID = sha256 of everything before the u32 signature length; option ID =
//! sha256 of all bytes. The proposer signs `BuildHeader(chain, parent, id)`
//! (u16 0 + chain 32 + parent 32 + id 32) with its staking key
//! (`staking.CheckSignature`: RSA PKCS1v15 SHA256 or ECDSA P-256 SHA256 ASN.1).

use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct Env<'a> {
    pub ty: u32,
    pub parent: [u8; 32],
    /// seconds (0 for an option)
    pub ts: u64,
    pub p_height: u64,
    pub cert: &'a [u8],
    pub inner: &'a [u8],
    /// Granite epoch (P height, number, start time)
    pub epoch: Option<(u64, u64, i64)>,
    pub sig: &'a [u8],
    pub id: [u8; 32],
}

struct R<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

/// Parses a post-fork proposervm block or option; None if `b` is not one.
pub fn parse(b: &[u8]) -> Option<Env<'_>> {
    let mut r = R { b, p: 0 };
    if r.u16()? != 0 {
        return None;
    }
    let ty = r.u32()?;
    match ty {
        0 | 2 => {
            let parent = r.take(32)?.try_into().ok()?;
            let ts = r.u64()?;
            let p_height = r.u64()?;
            let cert = r.bytes()?;
            let inner = r.bytes()?;
            let epoch = if ty == 2 { Some((r.u64()?, r.u64()?, r.u64()? as i64)) } else { None };
            let unsigned = r.p;
            let sig = r.bytes()?;
            if r.p != b.len() {
                return None;
            }
            Some(Env { ty, parent, ts, p_height, cert, inner, epoch, sig, id: Sha256::digest(&b[..unsigned]).into() })
        }
        1 => {
            let parent = r.take(32)?.try_into().ok()?;
            let inner = r.bytes()?;
            if r.p != b.len() {
                return None;
            }
            Some(Env { ty, parent, ts: 0, p_height: 0, cert: &[], inner, epoch: None, sig: &[], id: Sha256::digest(b).into() })
        }
        _ => None,
    }
}

/// `BuildHeader(chain, parent, id).Bytes()`.
pub fn header_bytes(chain: &[u8; 32], parent: &[u8; 32], id: &[u8; 32]) -> [u8; 98] {
    let mut h = [0u8; 98];
    h[2..34].copy_from_slice(chain);
    h[34..66].copy_from_slice(parent);
    h[66..98].copy_from_slice(id);
    h
}

/// Checks the signature of a signed block; returns the signer node ID
/// (ripemd160(sha256(cert))), or None for an unsigned block (no cert, no
/// signature). Err when the signature does not check.
pub fn signer(e: &Env, chain: &[u8; 32]) -> Result<Option<[u8; 20]>, String> {
    if e.cert.is_empty() {
        return if e.sig.is_empty() { Ok(None) } else { Err("signature without a certificate".into()) };
    }
    let msg = header_bytes(chain, &e.parent, &e.id);
    use rustls::SignatureScheme as S;
    let ok = avanet::tls::verify_with_cert(e.cert, S::RSA_PKCS1_SHA256, &msg, e.sig) || avanet::tls::verify_with_cert(e.cert, S::ECDSA_NISTP256_SHA256, &msg, e.sig);
    if !ok {
        return Err("bad block signature".into());
    }
    Ok(Some(avanet::NodeId::from_cert(e.cert).0))
}

/// Fuji Granite (upgrade/upgrade.go:64-65 at v1.15.3): activation time and
/// epoch duration.
pub const FUJI_GRANITE_TIME: u64 = 1761750000; // 2025-10-29 15:00 UTC
pub const FUJI_GRANITE_EPOCH_S: i64 = 300;
/// Mainnet Granite (upgrade/upgrade.go:39-40 at v1.15.3).
pub const MAINNET_GRANITE_TIME: u64 = 1763568000; // 2025-11-19 16:00 UTC
pub const MAINNET_GRANITE_EPOCH_S: i64 = 300;

/// acp181.NewEpoch (vms/proposervm/acp181/epoch.go v1.15.3) for Fuji: the
/// epoch a child must carry. None = no epoch (before Granite or the zero epoch).
pub fn expected_epoch(parent_ph: u64, parent_epoch: Option<(u64, u64, i64)>, parent_ts: u64, child_ts: u64) -> Option<(u64, u64, i64)> {
    expected_epoch_on((FUJI_GRANITE_TIME, FUJI_GRANITE_EPOCH_S), parent_ph, parent_epoch, parent_ts, child_ts)
}

/// [`expected_epoch`] with the network's (Granite time, epoch duration).
pub fn expected_epoch_on(granite: (u64, i64), parent_ph: u64, parent_epoch: Option<(u64, u64, i64)>, parent_ts: u64, child_ts: u64) -> Option<(u64, u64, i64)> {
    if child_ts < granite.0 {
        return None;
    }
    match parent_epoch.filter(|e| *e != (0, 0, 0)) {
        None => Some((parent_ph, 1, parent_ts as i64)),
        Some(e) if (parent_ts as i64) < e.2 + granite.1 => Some(e),
        Some(e) => Some((parent_ph, e.1 + 1, parent_ts as i64)),
    }
}

/// The slot of a block (`proposer.TimeToSlot`): (time - parent time) / 5 s, 0 if earlier.
pub fn slot(parent_ts: u64, ts: u64) -> u64 {
    ts.saturating_sub(parent_ts) / 5
}
