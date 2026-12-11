//! keccak256 as Ethereum uses it.

use crate::types::H256;

pub fn keccak256(data: &[u8]) -> H256 {
    use keccak_asm::Digest;
    let mut h = keccak_asm::Keccak256::new();
    h.update(data);
    h.finalize().into()
}
