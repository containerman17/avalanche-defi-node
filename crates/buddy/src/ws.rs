//! A minimal WebSocket (RFC 6455) over a plain TCP stream, both roles:
//! the client (frames masked) for the buddy and the proxy feed, the server
//! (frames not masked) for the test mock. Text and binary messages,
//! fragmentation, ping/pong and close. No TLS, no extensions: the peers are
//! on 127.0.0.1 or inside a private tunnel.
//!
//! The reader and the writer are separate halves (`TcpStream::try_clone`), so
//! one thread can block in `read` while another sends a transaction.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const OP_CONT: u8 = 0;
pub const OP_TEXT: u8 = 1;
pub const OP_BIN: u8 = 2;
pub const OP_CLOSE: u8 = 8;
pub const OP_PING: u8 = 9;
pub const OP_PONG: u8 = 10;

/// Largest message accepted (a mainnet block frame is hex, about 2x the block).
pub const MAX_MSG: usize = 64 << 20;

#[derive(Clone)]
pub struct Writer {
    s: Arc<Mutex<(TcpStream, u64)>>, // stream, mask PRNG state (0 = server, no mask)
}

pub struct Reader {
    r: BufReader<TcpStream>,
    w: Writer,
}

fn err(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}

/// Splits `ws://host:port/path` into (host:port, path).
pub fn parse_url(url: &str) -> io::Result<(String, String)> {
    let rest = url.strip_prefix("ws://").ok_or_else(|| err(format!("{url}: only ws:// is supported")))?;
    let (hp, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    Ok((hp.to_string(), path.to_string()))
}

/// Client handshake.
pub fn connect(url: &str, timeout: Duration) -> io::Result<(Reader, Writer)> {
    let (hp, path) = parse_url(url)?;
    let addr = hp.to_socket_addrs()?.next().ok_or_else(|| err(format!("{hp}: no address")))?;
    let s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(timeout))?;
    let seed = crate::clock::wall_ns() | 1;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {hp}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    (&s).write_all(req.as_bytes())?;
    let mut r = BufReader::with_capacity(1 << 20, s.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    if !line.starts_with("HTTP/1.1 101") {
        return Err(err(format!("handshake: {}", line.trim_end())));
    }
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Err(err("handshake: eof"));
        }
        if line == "\r\n" {
            break;
        }
    }
    let w = Writer { s: Arc::new(Mutex::new((s, seed))) };
    Ok((Reader { r, w: w.clone() }, w))
}

/// Server handshake on an accepted stream (test mock only; the accept key is
/// not computed, the client here does not check it).
pub fn accept(s: TcpStream) -> io::Result<(Reader, Writer)> {
    s.set_nodelay(true)?;
    let mut r = BufReader::with_capacity(1 << 20, s.try_clone()?);
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Err(err("handshake: eof"));
        }
        if line == "\r\n" {
            break;
        }
    }
    (&s).write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")?;
    let w = Writer { s: Arc::new(Mutex::new((s, 0))) };
    Ok((Reader { r, w: w.clone() }, w))
}

impl Writer {
    pub fn send(&self, op: u8, data: &[u8]) -> io::Result<()> {
        let mut g = self.s.lock().unwrap();
        let (s, st) = &mut *g;
        let mut f = Vec::with_capacity(data.len() + 14);
        f.push(0x80 | op);
        let m = if *st != 0 { 0x80 } else { 0 };
        match data.len() {
            n if n < 126 => f.push(m | n as u8),
            n if n < 65536 => {
                f.push(m | 126);
                f.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                f.push(m | 127);
                f.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        if *st != 0 {
            *st ^= *st << 13;
            *st ^= *st >> 7;
            *st ^= *st << 17;
            let key = (*st as u32).to_be_bytes();
            f.extend_from_slice(&key);
            f.extend(data.iter().enumerate().map(|(i, b)| b ^ key[i & 3]));
        } else {
            f.extend_from_slice(data);
        }
        s.write_all(&f)
    }
    pub fn text(&self, data: &[u8]) -> io::Result<()> {
        self.send(OP_TEXT, data)
    }
    /// Bytes already framed, in one write (tests: several frames in one TCP segment).
    pub fn raw(&self, bytes: &[u8]) -> io::Result<()> {
        self.s.lock().unwrap().0.write_all(bytes)
    }
    pub fn shutdown(&self) {
        let _ = self.s.lock().unwrap().0.shutdown(std::net::Shutdown::Both);
    }
}

impl Reader {
    /// True when the read buffer already holds one whole final data frame (no socket wait for
    /// the next `read`); false for anything else (partial, control or fragmented frames).
    pub fn frame_ready(&self) -> bool {
        let b = self.r.buffer();
        if b.len() < 2 || b[0] & 0x80 == 0 || !matches!(b[0] & 0x0f, OP_TEXT | OP_BIN) {
            return false;
        }
        let (mut n, mut at) = ((b[1] & 0x7f) as usize, 2usize);
        if n == 126 {
            if b.len() < 4 {
                return false;
            }
            n = u16::from_be_bytes([b[2], b[3]]) as usize;
            at = 4;
        } else if n == 127 {
            if b.len() < 10 {
                return false;
            }
            n = u64::from_be_bytes(b[2..10].try_into().unwrap()).min(usize::MAX as u64 / 2) as usize;
            at = 10;
        }
        if b[1] & 0x80 != 0 {
            at += 4;
        }
        b.len() >= at.saturating_add(n)
    }
    pub fn set_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.r.get_ref().set_read_timeout(t)
    }

    /// Reads the next data message into `buf` (cleared first) and returns its
    /// opcode. Pings are answered, pongs skipped; a close frame is an error.
    pub fn read(&mut self, buf: &mut Vec<u8>) -> io::Result<u8> {
        buf.clear();
        let mut op = None;
        loop {
            let mut h = [0u8; 2];
            self.r.read_exact(&mut h)?;
            let fin = h[0] & 0x80 != 0;
            let fop = h[0] & 0x0f;
            let masked = h[1] & 0x80 != 0;
            let mut n = (h[1] & 0x7f) as u64;
            if n == 126 {
                let mut b = [0u8; 2];
                self.r.read_exact(&mut b)?;
                n = u16::from_be_bytes(b) as u64;
            } else if n == 127 {
                let mut b = [0u8; 8];
                self.r.read_exact(&mut b)?;
                n = u64::from_be_bytes(b);
            }
            let mut key = [0u8; 4];
            if masked {
                self.r.read_exact(&mut key)?;
            }
            if n as usize > MAX_MSG || buf.len() + n as usize > MAX_MSG {
                return Err(err(format!("message over {MAX_MSG} bytes")));
            }
            if fop >= 8 {
                let mut p = vec![0u8; n as usize];
                self.r.read_exact(&mut p)?;
                if masked {
                    p.iter_mut().enumerate().for_each(|(i, b)| *b ^= key[i & 3]);
                }
                match fop {
                    OP_PING => self.w.send(OP_PONG, &p)?,
                    OP_PONG => {}
                    _ => {
                        let _ = self.w.send(OP_CLOSE, &p);
                        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "close frame"));
                    }
                }
                continue;
            }
            match (op, fop) {
                (None, OP_TEXT | OP_BIN) => op = Some(fop),
                (Some(_), OP_CONT) => {}
                _ => return Err(err(format!("bad frame opcode {fop}"))),
            }
            let start = buf.len();
            buf.resize(start + n as usize, 0);
            self.r.read_exact(&mut buf[start..])?;
            if masked {
                buf[start..].iter_mut().enumerate().for_each(|(i, b)| *b ^= key[i & 3]);
            }
            if fin {
                return Ok(op.unwrap());
            }
        }
    }
}
