use super::Rpc;
use serde_json::Value;
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const WORKERS: usize = 16;
const MAX_HEADER: usize = 16 << 10;
const MAX_BODY: usize = 2 << 20;
const TIMEOUT: Duration = Duration::from_secs(5);

pub struct Listener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}

impl Listener {
    pub fn bind(addr: SocketAddr, service: Arc<Rpc>) -> anyhow::Result<Self> {
        Ok(Self::listen(addr, move |input| service.handle(input))?)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    // Own the sockets so a stalled request cannot keep the state open during shutdown.
    fn listen(
        addr: SocketAddr,
        handle: impl Fn(Value) -> Option<Value> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let socket = TcpListener::bind(addr)?;
        let addr = socket.local_addr()?;
        socket.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let handle = Arc::new(handle);
        let task = thread::Builder::new()
            .name("rpc-listener".into())
            .spawn(move || {
                let mut active = Vec::<(TcpStream, JoinHandle<()>)>::new();
                while !done.load(Ordering::Acquire) {
                    active.retain(|(_, t)| !t.is_finished());
                    let (mut stream, _) = match socket.accept() {
                        Ok(pair) => pair,
                        Err(e) => {
                            if e.kind() != io::ErrorKind::WouldBlock {
                                eprintln!("rpc accept: {e}");
                            }
                            thread::park_timeout(Duration::from_millis(5));
                            continue;
                        }
                    };
                    if active.len() == WORKERS {
                        let _ = stream.set_nonblocking(true);
                        let _ = reply(&mut stream, "503 Service Unavailable", &[]);
                        continue;
                    }
                    let Ok(ctrl) = stream.try_clone() else {
                        continue;
                    };
                    let handle = handle.clone();
                    let worker = thread::Builder::new().name("rpc".into()).spawn(move || {
                        let _ = serve(&mut stream, &*handle);
                    });
                    if let Ok(t) = worker {
                        active.push((ctrl, t));
                    }
                }
                for (s, _) in &active {
                    let _ = s.shutdown(Shutdown::Both);
                }
                for (_, t) in active {
                    let _ = t.join();
                }
            })?;
        Ok(Self {
            addr,
            stop,
            task: Some(task),
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(task) = self.task.take() {
            task.thread().unpark();
            let _ = task.join();
        }
    }
}

fn reply(s: &mut TcpStream, status: &str, body: &[u8]) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
    if status.starts_with("405") {
        head.push_str("Allow: POST\r\n");
    }
    if !body.is_empty() {
        head.push_str("Content-Type: application/json\r\n");
    }
    if !status.starts_with("204") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes())?;
    s.write_all(body)
}

fn serve(s: &mut TcpStream, handle: &impl Fn(Value) -> Option<Value>) -> io::Result<()> {
    s.set_write_timeout(Some(TIMEOUT))?;
    let body = match read_request(s) {
        Ok(bytes) => bytes,
        Err(status) => return reply(s, status, &[]),
    };
    let response = match serde_json::from_slice(&body) {
        Ok(input) => handle(input),
        Err(_) => Some(super::error(&Value::Null, -32700, "Parse error")),
    };
    match response {
        Some(value) => reply(s, "200 OK", &serde_json::to_vec(&value)?),
        None => reply(s, "204 No Content", &[]),
    }
}

fn read_request(s: &mut TcpStream) -> Result<Vec<u8>, &'static str> {
    const BAD: &str = "400 Bad Request";
    const TIMEOUT_STATUS: &str = "408 Request Timeout";
    let start = Instant::now();
    let read = |mut s: &TcpStream, buf: &mut [u8]| {
        let remaining = TIMEOUT.checked_sub(start.elapsed()).ok_or(TIMEOUT_STATUS)?;
        s.set_read_timeout(Some(remaining))
            .map_err(|_| TIMEOUT_STATUS)?;
        match s.read(buf) {
            Ok(0) => Err(BAD),
            Ok(n) => Ok(n),
            Err(_) => Err(TIMEOUT_STATUS),
        }
    };
    let mut buf = [0; MAX_HEADER];
    let mut n = 0;
    loop {
        if n == buf.len() {
            return Err("431 Request Header Fields Too Large");
        }
        let from = n.saturating_sub(3);
        n += read(s, &mut buf[n..])?;
        if buf[from..n].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let httparse::Status::Complete(offset) = req.parse(&buf[..n]).map_err(|_| BAD)? else {
        return Err(BAD);
    };
    if !matches!(req.path, Some("/" | "/ext/bc/C/rpc")) {
        return Err("404 Not Found");
    }
    if req.method != Some("POST") {
        return Err("405 Method Not Allowed");
    }
    let mut len = None;
    let mut expect = false;
    for h in req.headers {
        if h.name.eq_ignore_ascii_case("Content-Length") {
            if len.is_some() || !h.value.iter().all(u8::is_ascii_digit) {
                return Err(BAD);
            }
            len = Some(
                std::str::from_utf8(h.value)
                    .map_err(|_| BAD)?
                    .parse::<usize>()
                    .map_err(|_| BAD)?,
            );
        } else if h.name.eq_ignore_ascii_case("Transfer-Encoding") {
            return Err("501 Not Implemented");
        } else if h.name.eq_ignore_ascii_case("Expect") {
            if !h.value.eq_ignore_ascii_case(b"100-continue") {
                return Err("417 Expectation Failed");
            }
            expect = true;
        }
    }
    let len = len.ok_or("411 Length Required")?;
    if len > MAX_BODY {
        return Err("413 Payload Too Large");
    }
    let mut body = vec![0; len];
    let mut used = (n - offset).min(len);
    body[..used].copy_from_slice(&buf[offset..offset + used]);
    if expect && used < len {
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(|_| BAD)?;
    }
    while used < len {
        used += read(s, &mut body[used..])?;
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_routes_errors_notifications_and_stalled_shutdown() {
        let server = Listener::listen("127.0.0.1:0".parse().unwrap(), |v| {
            (!v.is_null()).then_some(v)
        })
        .unwrap();
        let addr = server.local_addr();
        let request = |raw: &str| {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream.write_all(raw.as_bytes()).unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            let (head, body) = reply.split_once("\r\n\r\n").unwrap();
            (
                head.split_whitespace().nth(1).unwrap().to_owned(),
                body.to_owned(),
            )
        };
        let mut stalled = TcpStream::connect(addr).unwrap();
        stalled
            .write_all(b"POST / HTTP/1.1\r\nContent-Length: 200\r\n\r\n{")
            .unwrap();
        let (status, body) = request("POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n[");
        assert_eq!(status, "200");
        let error: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(error["error"]["code"], -32700);
        assert_eq!(error.get("id"), Some(&Value::Null));
        assert_eq!(
            request("POST /ext/bc/C/rpc HTTP/1.1\r\ncontent-length: 3\r\n\r\n[1]").1,
            "[1]"
        );
        assert_eq!(
            request("POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nnull"),
            ("204".into(), String::new())
        );
        assert_eq!(
            request("POST / HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n").0,
            "413"
        );
        assert_eq!(request("GET / HTTP/1.1\r\n\r\n").0, "405");
        assert_eq!(request("POST /no HTTP/1.1\r\n\r\n").0, "404");
        let start = Instant::now();
        drop(server);
        assert!(start.elapsed() < TIMEOUT / 2);
        assert!(TcpListener::bind(addr).is_ok());
    }
}
