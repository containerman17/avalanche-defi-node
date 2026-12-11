//! Basic types, account and storage leaf encodings, errors.

use std::fmt;

pub type H256 = [u8; 32];
pub type Address = [u8; 20];

/// keccak256(rlp("")): the root of an empty trie.
pub const EMPTY_ROOT: H256 = hex32("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
/// keccak256(""): the code hash of an account without code.
pub const EMPTY_CODE: H256 = hex32("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");

pub const fn hex32(s: &str) -> H256 {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("bad hex"),
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// An account's fields (the storage root is the store's to compute).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Account {
    pub nonce: u64,
    /// big-endian u256
    pub balance: [u8; 32],
    pub code_hash: H256,
    /// coreth's fifth field (heldXChainAsset, formerly IsMultiCoin)
    pub multicoin: bool,
}

impl Default for Account {
    fn default() -> Self {
        Account { nonce: 0, balance: [0; 32], code_hash: EMPTY_CODE, multicoin: false }
    }
}

pub fn trim(v: &[u8]) -> &[u8] {
    let i = v.iter().position(|&x| x != 0).unwrap_or(v.len());
    &v[i..]
}

/// Appends the account leaf value: RLP [nonce, balance, root, codeHash(, multicoin)].
pub fn account_leaf(out: &mut Vec<u8>, a: &Account, root: &H256, five_fields: bool) {
    let s = out.len();
    crate::rlp::put_u64(out, a.nonce);
    crate::rlp::put_bytes(out, trim(&a.balance));
    crate::rlp::put_bytes(out, root);
    crate::rlp::put_bytes(out, &a.code_hash);
    if five_fields {
        out.push(if a.multicoin { 0x01 } else { 0x80 });
    }
    crate::rlp::wrap_list(out, s);
}

/// Appends the storage leaf value: RLP of the left-trimmed word.
pub fn storage_leaf(out: &mut Vec<u8>, v: &H256) {
    crate::rlp::put_bytes(out, trim(v));
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    /// a checksum or structure check failed: the data cannot be trusted
    Corrupt(String),
    /// a computed root differs from the one it must equal
    RootMismatch { what: String, want: H256, got: H256 },
    /// a caller error (wrong height, unsorted input, ...)
    Invalid(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Corrupt(s) => write!(f, "corrupt: {s}"),
            Error::RootMismatch { what, want, got } => {
                write!(f, "root mismatch ({what}): want {} got {}", hex(want), hex(got))
            }
            Error::Invalid(s) => write!(f, "invalid: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn corrupt<T>(s: impl Into<String>) -> Result<T> {
    Err(Error::Corrupt(s.into()))
}
