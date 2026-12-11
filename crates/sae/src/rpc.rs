//! A small blocking JSON-RPC client for the public endpoints: batches, a
//! generic user agent, and exponential backoff on 429 / transport errors.

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::time::Duration;

pub struct Rpc {
    pub url: String,
    agent: ureq::Agent,
}

impl Rpc {
    pub fn new(url: &str) -> Rpc {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(60)).user_agent("defi-node-test").build();
        Rpc { url: url.to_string(), agent }
    }

    fn post(&self, body: &Value) -> Result<Value> {
        let mut delay = 1u64;
        let mut last = String::new();
        for _ in 0..14 {
            match self.agent.post(&self.url).set("content-type", "application/json").send_json(body.clone()) {
                Ok(r) => match r.into_json::<Value>() {
                    Ok(v) => return Ok(v),
                    Err(e) => last = format!("decode: {e}"),
                },
                Err(ureq::Error::Status(code, r)) => {
                    last = format!("http {code}: {}", r.into_string().unwrap_or_default().chars().take(200).collect::<String>());
                }
                Err(e) => last = format!("{e}"),
            }
            eprintln!("rpc {}: {last}; retry in {delay}s; request {}", self.url, body.to_string().chars().take(300).collect::<String>());
            std::thread::sleep(Duration::from_secs(delay));
            delay = (delay * 2).min(30);
        }
        bail!("rpc {} failed: {last}", self.url)
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let mut delay = 1u64;
        for _ in 0..8 {
            let v = self.post(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))?;
            if let Some(e) = v.get("error") {
                // Rate limits come back as RPC errors on some providers.
                let s = e.to_string();
                if s.contains("limit") || s.contains("429") || s.contains("timeout") {
                    eprintln!("rpc {method}: {s}; retry in {delay}s");
                    std::thread::sleep(Duration::from_secs(delay));
                    delay = (delay * 2).min(30);
                    continue;
                }
                bail!("rpc {method} {params}: {s}");
            }
            return v.get("result").cloned().ok_or_else(|| anyhow!("rpc {method}: no result"));
        }
        bail!("rpc {method} {params}: rate limited")
    }

    /// One batch; results in request order. Any per-item error fails the batch
    /// after retries.
    pub fn batch(&self, reqs: &[(&str, Value)]) -> Result<Vec<Value>> {
        if reqs.is_empty() {
            return Ok(vec![]);
        }
        let body: Vec<Value> = reqs.iter().enumerate().map(|(i, (m, p))| json!({"jsonrpc": "2.0", "id": i, "method": m, "params": p})).collect();
        let body = Value::Array(body);
        let mut delay = 1u64;
        for _ in 0..8 {
            let v = self.post(&body)?;
            let Some(arr) = v.as_array() else {
                eprintln!("rpc batch: not an array: {}; retry in {delay}s", v.to_string().chars().take(200).collect::<String>());
                std::thread::sleep(Duration::from_secs(delay));
                delay = (delay * 2).min(30);
                continue;
            };
            let mut out = vec![Value::Null; reqs.len()];
            let mut err = None;
            for item in arr {
                let id = item.get("id").and_then(Value::as_u64).unwrap_or(u64::MAX) as usize;
                if let Some(e) = item.get("error") {
                    err = Some(e.to_string());
                    continue;
                }
                if id < out.len() {
                    out[id] = item.get("result").cloned().unwrap_or(Value::Null);
                }
            }
            if let Some(e) = err {
                eprintln!("rpc batch item error: {e}; retry in {delay}s");
                std::thread::sleep(Duration::from_secs(delay));
                delay = (delay * 2).min(30);
                continue;
            }
            if arr.len() != reqs.len() {
                eprintln!("rpc batch: {} results for {} requests; retry", arr.len(), reqs.len());
                std::thread::sleep(Duration::from_secs(delay));
                continue;
            }
            return Ok(out);
        }
        bail!("rpc batch of {} failed", reqs.len())
    }
}

pub fn hex_u64(v: &Value) -> Result<u64> {
    let s = v.as_str().ok_or_else(|| anyhow!("not a hex string: {v}"))?;
    Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
}
