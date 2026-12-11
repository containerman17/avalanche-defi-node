//! The p2p.proto messages avanet sends and reads, hand-encoded.
//!
//! Wire: each frame is a 4-byte big-endian length, then a protobuf
//! `p2p.Message` (`network/peer/msg_length.go`, `proto/p2p/p2p.proto`). A
//! message may be wrapped as `compressed_zstd` (field 2), which holds the
//! zstd of another `p2p.Message` (`message/messages.go` unmarshal). We send
//! uncompressed; peers read both.
//!
//! Encoding follows Go's proto3 marshal: fields in number order, zero values
//! left out. The golden tests check the bytes against avalanchego v1.15.3.

use crate::ids::Id;

// oneof field numbers of p2p.Message
pub const F_COMPRESSED_ZSTD: u32 = 2;
pub const F_PING: u32 = 11;
pub const F_PONG: u32 = 12;
pub const F_HANDSHAKE: u32 = 13;
pub const F_PEER_LIST: u32 = 14;
pub const F_GET_ACCEPTED_FRONTIER: u32 = 19;
pub const F_ACCEPTED_FRONTIER: u32 = 20;
pub const F_GET_ACCEPTED: u32 = 21;
pub const F_ACCEPTED: u32 = 22;
pub const F_GET_ANCESTORS: u32 = 23;
pub const F_ANCESTORS: u32 = 24;
pub const F_GET: u32 = 25;
pub const F_PUT: u32 = 26;
pub const F_PUSH_QUERY: u32 = 27;
pub const F_PULL_QUERY: u32 = 28;
pub const F_CHITS: u32 = 29;
pub const F_APP_REQUEST: u32 = 30;
pub const F_APP_GOSSIP: u32 = 32;
pub const F_GET_PEER_LIST: u32 = 35;

/// Max frame length (`constants.DefaultMaxMessageSize`, 2 MiB).
pub const MAX_MESSAGE_SIZE: usize = 2 * 1024 * 1024;

// ---------- encoding ----------

#[inline]
pub fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

#[inline]
pub fn put_varint(b: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        b.push((v as u8) | 0x80);
        v >>= 7;
    }
    b.push(v as u8);
}

#[inline]
fn tag_len(f: u32) -> usize {
    varint_len((f as u64) << 3)
}
#[inline]
fn put_tag(b: &mut Vec<u8>, f: u32, wt: u8) {
    put_varint(b, ((f as u64) << 3) | wt as u64)
}
/// size of a varint field, 0 if v == 0
#[inline]
fn lv(f: u32, v: u64) -> usize {
    if v == 0 {
        0
    } else {
        tag_len(f) + varint_len(v)
    }
}
/// size of a bytes field, 0 if empty
#[inline]
fn lb(f: u32, n: usize) -> usize {
    if n == 0 {
        0
    } else {
        tag_len(f) + varint_len(n as u64) + n
    }
}
/// size of an embedded message field (always written, even empty)
#[inline]
fn lm(f: u32, n: usize) -> usize {
    tag_len(f) + varint_len(n as u64) + n
}
#[inline]
fn wv(b: &mut Vec<u8>, f: u32, v: u64) {
    if v != 0 {
        put_tag(b, f, 0);
        put_varint(b, v);
    }
}
#[inline]
fn wb(b: &mut Vec<u8>, f: u32, d: &[u8]) {
    if !d.is_empty() {
        put_tag(b, f, 2);
        put_varint(b, d.len() as u64);
        b.extend_from_slice(d);
    }
}
#[inline]
fn wm(b: &mut Vec<u8>, f: u32, n: usize) {
    put_tag(b, f, 2);
    put_varint(b, n as u64);
}

/// Handshake fields (`message/outbound_msg_builder.go` Handshake).
pub struct HandshakeOut<'a> {
    pub network_id: u32,
    pub my_time: u64,
    /// 4 bytes for IPv4, 16 for IPv6 (Go `Addr().AsSlice()`)
    pub ip_addr: &'a [u8],
    pub ip_port: u16,
    pub upgrade_time: u64,
    pub ip_signing_time: u64,
    pub ip_node_id_sig: &'a [u8],
    pub client_name: &'a str,
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub known_peers_filter: &'a [u8],
    pub known_peers_salt: &'a [u8],
    pub ip_bls_sig: &'a [u8],
    pub all_subnets: bool,
}

/// One outbound message.
pub enum Out<'a> {
    Handshake(&'a HandshakeOut<'a>),
    /// PeerList with no entries (our reply to a Handshake).
    PeerListEmpty,
    GetPeerList { filter: &'a [u8], salt: &'a [u8] },
    Ping { uptime: u32 },
    Pong,
    PullQuery { chain: &'a Id, req: u32, deadline_ns: u64, block: &'a Id, height: u64 },
    Get { chain: &'a Id, req: u32, deadline_ns: u64, block: &'a Id },
    GetAncestors { chain: &'a Id, req: u32, deadline_ns: u64, block: &'a Id },
    GetAcceptedFrontier { chain: &'a Id, req: u32, deadline_ns: u64 },
    GetAccepted { chain: &'a Id, req: u32, deadline_ns: u64, ids: &'a [Id] },
    AppGossip { chain: &'a Id, bytes: &'a [u8] },
    /// Put: our answer to a peer's Get (`message/outbound_msg_builder.go` Put).
    Put { chain: &'a Id, req: u32, container: &'a [u8] },
}

impl Out<'_> {
    fn field(&self) -> u32 {
        match self {
            Out::Handshake(_) => F_HANDSHAKE,
            Out::PeerListEmpty => F_PEER_LIST,
            Out::GetPeerList { .. } => F_GET_PEER_LIST,
            Out::Ping { .. } => F_PING,
            Out::Pong => F_PONG,
            Out::PullQuery { .. } => F_PULL_QUERY,
            Out::Get { .. } => F_GET,
            Out::GetAncestors { .. } => F_GET_ANCESTORS,
            Out::GetAcceptedFrontier { .. } => F_GET_ACCEPTED_FRONTIER,
            Out::GetAccepted { .. } => F_GET_ACCEPTED,
            Out::AppGossip { .. } => F_APP_GOSSIP,
            Out::Put { .. } => F_PUT,
        }
    }

    fn inner_len(&self) -> usize {
        match self {
            Out::Handshake(h) => {
                let client = lb(1, h.client_name.len()) + lv(2, h.major as u64) + lv(3, h.minor as u64) + lv(4, h.patch as u64);
                let bloom = lb(1, h.known_peers_filter.len()) + lb(2, h.known_peers_salt.len());
                lv(1, h.network_id as u64)
                    + lv(2, h.my_time)
                    + lb(3, h.ip_addr.len())
                    + lv(4, h.ip_port as u64)
                    + lv(5, h.upgrade_time)
                    + lv(6, h.ip_signing_time)
                    + lb(7, h.ip_node_id_sig.len())
                    + lm(9, client)
                    + lm(12, bloom)
                    + lb(13, h.ip_bls_sig.len())
                    + lv(14, h.all_subnets as u64)
            }
            Out::PeerListEmpty | Out::Pong => 0,
            Out::GetPeerList { filter, salt } => lm(1, lb(1, filter.len()) + lb(2, salt.len())),
            Out::Ping { uptime } => lv(1, *uptime as u64),
            Out::PullQuery { req, deadline_ns, height, .. } => lb(1, 32) + lv(2, *req as u64) + lv(3, *deadline_ns) + lb(4, 32) + lv(6, *height),
            Out::Get { req, deadline_ns, .. } => lb(1, 32) + lv(2, *req as u64) + lv(3, *deadline_ns) + lb(4, 32),
            Out::GetAncestors { req, deadline_ns, .. } => lb(1, 32) + lv(2, *req as u64) + lv(3, *deadline_ns) + lb(4, 32) + lv(5, 2),
            Out::GetAcceptedFrontier { req, deadline_ns, .. } => lb(1, 32) + lv(2, *req as u64) + lv(3, *deadline_ns),
            Out::GetAccepted { req, deadline_ns, ids, .. } => lb(1, 32) + lv(2, *req as u64) + lv(3, *deadline_ns) + ids.len() * lb(4, 32),
            Out::AppGossip { bytes, .. } => lb(1, 32) + lb(2, bytes.len()),
            Out::Put { req, container, .. } => lb(1, 32) + lv(2, *req as u64) + lb(3, container.len()),
        }
    }

    /// Length of the protobuf (without the 4-byte frame length).
    pub fn len(&self) -> usize {
        lm(self.field(), self.inner_len())
    }

    /// Append the protobuf `p2p.Message` (no frame length).
    pub fn encode_body(&self, b: &mut Vec<u8>) {
        let n = self.inner_len();
        b.reserve(self.len());
        wm(b, self.field(), n);
        match self {
            Out::Handshake(h) => {
                wv(b, 1, h.network_id as u64);
                wv(b, 2, h.my_time);
                wb(b, 3, h.ip_addr);
                wv(b, 4, h.ip_port as u64);
                wv(b, 5, h.upgrade_time);
                wv(b, 6, h.ip_signing_time);
                wb(b, 7, h.ip_node_id_sig);
                let client = lb(1, h.client_name.len()) + lv(2, h.major as u64) + lv(3, h.minor as u64) + lv(4, h.patch as u64);
                wm(b, 9, client);
                wb(b, 1, h.client_name.as_bytes());
                wv(b, 2, h.major as u64);
                wv(b, 3, h.minor as u64);
                wv(b, 4, h.patch as u64);
                let bloom = lb(1, h.known_peers_filter.len()) + lb(2, h.known_peers_salt.len());
                wm(b, 12, bloom);
                wb(b, 1, h.known_peers_filter);
                wb(b, 2, h.known_peers_salt);
                wb(b, 13, h.ip_bls_sig);
                wv(b, 14, h.all_subnets as u64);
            }
            Out::PeerListEmpty | Out::Pong => {}
            Out::GetPeerList { filter, salt } => {
                wm(b, 1, lb(1, filter.len()) + lb(2, salt.len()));
                wb(b, 1, filter);
                wb(b, 2, salt);
            }
            Out::Ping { uptime } => wv(b, 1, *uptime as u64),
            Out::PullQuery { chain, req, deadline_ns, block, height } => {
                wb(b, 1, &chain.0);
                wv(b, 2, *req as u64);
                wv(b, 3, *deadline_ns);
                wb(b, 4, &block.0);
                wv(b, 6, *height);
            }
            Out::Get { chain, req, deadline_ns, block } => {
                wb(b, 1, &chain.0);
                wv(b, 2, *req as u64);
                wv(b, 3, *deadline_ns);
                wb(b, 4, &block.0);
            }
            Out::GetAncestors { chain, req, deadline_ns, block } => {
                wb(b, 1, &chain.0);
                wv(b, 2, *req as u64);
                wv(b, 3, *deadline_ns);
                wb(b, 4, &block.0);
                wv(b, 5, 2); // ENGINE_TYPE_CHAIN
            }
            Out::GetAcceptedFrontier { chain, req, deadline_ns } => {
                wb(b, 1, &chain.0);
                wv(b, 2, *req as u64);
                wv(b, 3, *deadline_ns);
            }
            Out::GetAccepted { chain, req, deadline_ns, ids } => {
                wb(b, 1, &chain.0);
                wv(b, 2, *req as u64);
                wv(b, 3, *deadline_ns);
                for id in ids.iter() {
                    wb(b, 4, &id.0);
                }
            }
            Out::AppGossip { chain, bytes } => {
                wb(b, 1, &chain.0);
                wb(b, 2, bytes);
            }
            Out::Put { chain, req, container } => {
                wb(b, 1, &chain.0);
                wv(b, 2, *req as u64);
                wb(b, 3, container);
            }
        }
    }

    /// Append one frame: 4-byte big-endian length, then the body.
    pub fn encode_frame(&self, b: &mut Vec<u8>) {
        let n = self.len();
        b.reserve(4 + n);
        b.extend_from_slice(&(n as u32).to_be_bytes());
        self.encode_body(b);
    }
}

// ---------- decoding ----------

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    BadWireType,
    BadField(&'static str),
    Empty,
    Zstd,
    TooLarge,
}

pub enum Val<'a> {
    V(u64),
    B(&'a [u8]),
    Other,
}

/// Field reader over a protobuf message (no copy).
pub struct Fields<'a> {
    b: &'a [u8],
}

impl<'a> Fields<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Fields { b }
    }
    fn varint(&mut self) -> Result<u64, DecodeError> {
        let mut v = 0u64;
        for i in 0..10 {
            let Some((&c, rest)) = self.b.split_first() else { return Err(DecodeError::Truncated) };
            self.b = rest;
            v |= ((c & 0x7f) as u64) << (7 * i);
            if c < 0x80 {
                return Ok(v);
            }
        }
        Err(DecodeError::Truncated)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.b.len() < n {
            return Err(DecodeError::Truncated);
        }
        let (a, r) = self.b.split_at(n);
        self.b = r;
        Ok(a)
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u32, Val<'a>), DecodeError>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.b.is_empty() {
            return None;
        }
        Some((|| {
            let t = self.varint()?;
            let f = (t >> 3) as u32;
            let v = match t & 7 {
                0 => Val::V(self.varint()?),
                1 => {
                    self.take(8)?;
                    Val::Other
                }
                2 => {
                    let n = self.varint()? as usize;
                    Val::B(self.take(n)?)
                }
                5 => {
                    self.take(4)?;
                    Val::Other
                }
                _ => return Err(DecodeError::BadWireType),
            };
            Ok((f, v))
        })())
    }
}

#[derive(Default, Debug)]
pub struct HandshakeIn<'a> {
    pub network_id: u32,
    pub my_time: u64,
    pub ip_addr: &'a [u8],
    pub ip_port: u32,
    pub upgrade_time: u64,
    pub ip_signing_time: u64,
    pub ip_node_id_sig: &'a [u8],
    pub client_name: &'a [u8],
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub known_peers_filter: &'a [u8],
    pub known_peers_salt: &'a [u8],
    pub ip_bls_sig: &'a [u8],
    pub all_subnets: bool,
    pub tracked_subnets: u32,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ClaimedIpIn<'a> {
    pub cert: &'a [u8],
    pub ip_addr: &'a [u8],
    pub ip_port: u32,
    pub timestamp: u64,
    pub signature: &'a [u8],
    pub tx_id: &'a [u8],
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ChitsIn<'a> {
    pub chain: &'a [u8],
    pub req: u32,
    pub preferred: &'a [u8],
    pub accepted: &'a [u8],
    pub preferred_at_height: &'a [u8],
    pub accepted_height: u64,
}

/// One inbound message, borrowing from the frame.
#[derive(Debug)]
pub enum In<'a> {
    Handshake(HandshakeIn<'a>),
    /// raw PeerList body; iterate with [`peer_list`]
    PeerList(&'a [u8]),
    GetPeerList,
    Ping { uptime: u32 },
    Pong,
    Chits(ChitsIn<'a>),
    Put { chain: &'a [u8], req: u32, container: &'a [u8] },
    /// raw Ancestors body; iterate with [`ancestors`]
    Ancestors { chain: &'a [u8], req: u32, body: &'a [u8] },
    AcceptedFrontier { chain: &'a [u8], req: u32, container_id: &'a [u8] },
    /// raw Accepted body; iterate the IDs with [`accepted_ids`]
    Accepted { chain: &'a [u8], req: u32, body: &'a [u8] },
    /// PushQuery: a block sent with a query (validators send it only to validators)
    PushQuery { chain: &'a [u8], req: u32, container: &'a [u8], height: u64 },
    AppGossip { chain: &'a [u8], bytes: &'a [u8] },
    /// Get: a peer asks us for one container (we answer with [`Out::Put`])
    Get { chain: &'a [u8], req: u32, deadline_ns: u64, container_id: &'a [u8] },
    /// any other op, by p2p.Message field number
    Other(u32),
}

fn u32of(v: u64) -> u32 {
    v as u32
}

/// Decode a p2p.Message body (after the frame length). If it is a
/// compressed_zstd wrapper, returns `Err(Compressed)` via [`Wrapped`].
pub enum Wrapped<'a> {
    Plain(In<'a>),
    Zstd(&'a [u8]),
}

pub fn decode(b: &[u8]) -> Result<Wrapped<'_>, DecodeError> {
    let mut it = Fields::new(b);
    let Some(r) = it.next() else { return Err(DecodeError::Empty) };
    let (f, v) = r?;
    let Val::B(body) = v else { return Err(DecodeError::BadWireType) };
    if f == F_COMPRESSED_ZSTD {
        return Ok(Wrapped::Zstd(body));
    }
    Ok(Wrapped::Plain(decode_inner(f, body)?))
}

fn decode_inner(f: u32, body: &[u8]) -> Result<In<'_>, DecodeError> {
    let fs = Fields::new(body);
    Ok(match f {
        F_HANDSHAKE => {
            let mut h = HandshakeIn::default();
            for r in fs {
                match r? {
                    (1, Val::V(v)) => h.network_id = u32of(v),
                    (2, Val::V(v)) => h.my_time = v,
                    (3, Val::B(v)) => h.ip_addr = v,
                    (4, Val::V(v)) => h.ip_port = u32of(v),
                    (5, Val::V(v)) => h.upgrade_time = v,
                    (6, Val::V(v)) => h.ip_signing_time = v,
                    (7, Val::B(v)) => h.ip_node_id_sig = v,
                    (8, Val::B(_)) => h.tracked_subnets += 1,
                    (9, Val::B(c)) => {
                        for r in Fields::new(c) {
                            match r? {
                                (1, Val::B(v)) => h.client_name = v,
                                (2, Val::V(v)) => h.major = u32of(v),
                                (3, Val::V(v)) => h.minor = u32of(v),
                                (4, Val::V(v)) => h.patch = u32of(v),
                                _ => {}
                            }
                        }
                    }
                    (12, Val::B(c)) => {
                        for r in Fields::new(c) {
                            match r? {
                                (1, Val::B(v)) => h.known_peers_filter = v,
                                (2, Val::B(v)) => h.known_peers_salt = v,
                                _ => {}
                            }
                        }
                    }
                    (13, Val::B(v)) => h.ip_bls_sig = v,
                    (14, Val::V(v)) => h.all_subnets = v != 0,
                    _ => {}
                }
            }
            In::Handshake(h)
        }
        F_PEER_LIST => In::PeerList(body),
        F_GET_PEER_LIST => In::GetPeerList,
        F_PING => {
            let mut uptime = 0;
            for r in fs {
                if let (1, Val::V(v)) = r? {
                    uptime = u32of(v)
                }
            }
            In::Ping { uptime }
        }
        F_PONG => In::Pong,
        F_CHITS => {
            let mut c = ChitsIn::default();
            for r in fs {
                match r? {
                    (1, Val::B(v)) => c.chain = v,
                    (2, Val::V(v)) => c.req = u32of(v),
                    (3, Val::B(v)) => c.preferred = v,
                    (4, Val::B(v)) => c.accepted = v,
                    (5, Val::B(v)) => c.preferred_at_height = v,
                    (6, Val::V(v)) => c.accepted_height = v,
                    _ => {}
                }
            }
            In::Chits(c)
        }
        F_PUT | F_PUSH_QUERY => {
            let (mut chain, mut req, mut container, mut height): (&[u8], u32, &[u8], u64) = (&[], 0, &[], 0);
            let cf = if f == F_PUT { 3 } else { 4 };
            for r in fs {
                match r? {
                    (1, Val::B(v)) => chain = v,
                    (2, Val::V(v)) => req = u32of(v),
                    (x, Val::B(v)) if x == cf => container = v,
                    (6, Val::V(v)) => height = v,
                    _ => {}
                }
            }
            if f == F_PUT {
                In::Put { chain, req, container }
            } else {
                In::PushQuery { chain, req, container, height }
            }
        }
        F_ANCESTORS => {
            let (mut chain, mut req): (&[u8], u32) = (&[], 0);
            for r in fs {
                match r? {
                    (1, Val::B(v)) => chain = v,
                    (2, Val::V(v)) => req = u32of(v),
                    _ => {}
                }
            }
            In::Ancestors { chain, req, body }
        }
        F_ACCEPTED_FRONTIER => {
            let (mut chain, mut req, mut container_id): (&[u8], u32, &[u8]) = (&[], 0, &[]);
            for r in fs {
                match r? {
                    (1, Val::B(v)) => chain = v,
                    (2, Val::V(v)) => req = u32of(v),
                    (3, Val::B(v)) => container_id = v,
                    _ => {}
                }
            }
            In::AcceptedFrontier { chain, req, container_id }
        }
        F_ACCEPTED => {
            let (mut chain, mut req): (&[u8], u32) = (&[], 0);
            for r in fs {
                match r? {
                    (1, Val::B(v)) => chain = v,
                    (2, Val::V(v)) => req = u32of(v),
                    _ => {}
                }
            }
            In::Accepted { chain, req, body }
        }
        F_GET => {
            let (mut chain, mut req, mut deadline_ns, mut container_id): (&[u8], u32, u64, &[u8]) = (&[], 0, 0, &[]);
            for r in fs {
                match r? {
                    (1, Val::B(v)) => chain = v,
                    (2, Val::V(v)) => req = u32of(v),
                    (3, Val::V(v)) => deadline_ns = v,
                    (4, Val::B(v)) => container_id = v,
                    _ => {}
                }
            }
            In::Get { chain, req, deadline_ns, container_id }
        }
        F_APP_GOSSIP => {
            let (mut chain, mut bytes): (&[u8], &[u8]) = (&[], &[]);
            for r in fs {
                match r? {
                    (1, Val::B(v)) => chain = v,
                    (2, Val::B(v)) => bytes = v,
                    _ => {}
                }
            }
            In::AppGossip { chain, bytes }
        }
        other => In::Other(other),
    })
}

/// Container IDs of an Accepted body (field 3, in order).
pub fn accepted_ids(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    ancestors(body)
}

/// Containers of an Ancestors body (field 3, in order).
pub fn ancestors(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    Fields::new(body).filter_map(|r| match r {
        Ok((3, Val::B(v))) => Some(v),
        _ => None,
    })
}

/// Entries of a PeerList body.
pub fn peer_list(body: &[u8]) -> impl Iterator<Item = Result<ClaimedIpIn<'_>, DecodeError>> {
    Fields::new(body).filter_map(|r| match r {
        Ok((1, Val::B(e))) => {
            let mut c = ClaimedIpIn::default();
            for r in Fields::new(e) {
                match r {
                    Ok((1, Val::B(v))) => c.cert = v,
                    Ok((2, Val::B(v))) => c.ip_addr = v,
                    Ok((3, Val::V(v))) => c.ip_port = v as u32,
                    Ok((4, Val::V(v))) => c.timestamp = v,
                    Ok((5, Val::B(v))) => c.signature = v,
                    Ok((6, Val::B(v))) => c.tx_id = v,
                    Ok(_) => {}
                    Err(e) => return Some(Err(e)),
                }
            }
            Some(Ok(c))
        }
        Ok(_) => None,
        Err(e) => Some(Err(e)),
    })
}

/// Decompress a compressed_zstd payload into `out` (cleared first), max 2 MiB
/// as the Go side (`utils/compression/zstd_compressor.go`, maxSize).
pub fn unzstd(src: &[u8], out: &mut Vec<u8>, dec: &mut zstd::bulk::Decompressor<'static>) -> Result<(), DecodeError> {
    out.clear();
    out.reserve(MAX_MESSAGE_SIZE.min(src.len() * 8 + 1024));
    // decompress_to_buffer needs capacity; grow to the frame's content size
    let need = zstd::zstd_safe::get_frame_content_size(src).ok().flatten().unwrap_or(MAX_MESSAGE_SIZE as u64);
    if need > MAX_MESSAGE_SIZE as u64 {
        return Err(DecodeError::TooLarge);
    }
    out.reserve(need as usize);
    dec.decompress_to_buffer(src, out).map_err(|_| DecodeError::Zstd)?;
    Ok(())
}

/// Decode a full body, unwrapping zstd into `scratch`.
pub fn decode_any<'a>(b: &'a [u8], scratch: &'a mut Vec<u8>, dec: &mut zstd::bulk::Decompressor<'static>) -> Result<In<'a>, DecodeError> {
    match decode(b)? {
        Wrapped::Plain(m) => Ok(m),
        Wrapped::Zstd(z) => {
            unzstd(z, scratch, dec)?;
            match decode(scratch)? {
                Wrapped::Plain(m) => Ok(m),
                Wrapped::Zstd(_) => Err(DecodeError::BadField("nested zstd")),
            }
        }
    }
}
