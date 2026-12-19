//! HTTP requests use the same finalized state as socket readers. Archive
//! callers may be following a node that is still catching up.
mod chain;
mod execute;
mod http;
use crate::server::State;
use alloy_primitives::{hex, U256};
use anyhow::{bail, ensure, Context, Result};
use history::{Block, History, Log, LogFilter, StoredReceipt};
pub use http::Listener;
use sae::net::Net;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc};

pub struct Rpc {
    state: State,
    net: Net,
    dir: PathBuf,
    tx: Option<follower::TxOut>,
}

#[derive(Debug)]
struct Revert(pub Vec<u8>);
impl std::fmt::Display for Revert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("execution reverted")
    }
}
impl std::error::Error for Revert {}

#[derive(Debug)]
struct Fault(i32, String);
impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}
impl std::error::Error for Fault {}
fn fault(code: i32, msg: &str) -> anyhow::Error {
    Fault(code, msg.into()).into()
}
fn invalid(msg: &str) -> anyhow::Error {
    fault(-32602, msg)
}

fn q(x: u64) -> String {
    format!("0x{x:x}")
}
fn data(d: &[u8]) -> String {
    hex::encode_prefixed(d)
}
fn digits(v: &Value) -> Result<&str> {
    v.as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .filter(|v| v.as_bytes().iter().all(u8::is_ascii_hexdigit))
        .ok_or_else(|| invalid("expected 0x-prefixed hex"))
}
fn bytes<const N: usize>(v: &Value) -> Result<[u8; N]> {
    let mut out = [0; N];
    hex::decode_to_slice(digits(v)?, &mut out).map_err(|_| invalid("incorrect hex length"))?;
    Ok(out)
}
fn quantity(v: &Value) -> Result<u64> {
    let d = digits(v)?;
    if d.len() > 1 && d.starts_with('0') {
        return Err(invalid("leading zero in quantity"));
    }
    u64::from_str_radix(d, 16).map_err(|_| invalid("invalid or overflowing quantity"))
}
fn slot(v: &Value) -> Result<[u8; 32]> {
    let d = digits(v)?;
    if d.is_empty() || d.len() > 64 {
        return Err(invalid("invalid storage index"));
    }
    let index = U256::from_str_radix(d, 16).map_err(|_| invalid("invalid storage index"))?;
    Ok(sae::state::mask(index).to_be_bytes())
}

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

impl Rpc {
    pub fn new(state: State, net: Net, dir: PathBuf, tx: Option<follower::TxOut>) -> Arc<Self> {
        state.recent.enable();
        Arc::new(Self {
            state,
            net,
            dir,
            tx,
        })
    }

    fn tip(&self) -> u64 {
        let h = self.state.views.latest().height();
        self.state
            .archive
            .as_ref()
            .and_then(History::head)
            .map_or(h, |(n, _)| n.min(h))
    }
    fn history(&self) -> Result<&History> {
        self.state
            .archive
            .as_ref()
            .context("history requires --archive")
    }
    fn block(&self, n: u64) -> Result<Block> {
        ensure!(n <= self.tip(), "block not finalized locally");
        self.history()?
            .block(n)?
            .context("block outside local archive")
    }
    fn height(&self, v: &Value) -> Result<u64> {
        if let Some(obj) = v.as_object() {
            if obj.len() == 1 && obj.contains_key("blockNumber") {
                return quantity(&v["blockNumber"]);
            }
            if !obj.contains_key("blockHash")
                || obj
                    .keys()
                    .any(|s| s != "blockHash" && s != "requireCanonical")
                || obj.get("requireCanonical").is_some_and(|x| !x.is_boolean())
            {
                return Err(invalid("invalid block selector"));
            }
            let hash = bytes(&v["blockHash"])?;
            let b = self
                .history()?
                .block_by_hash(hash)?
                .context("unknown block")?;
            ensure!(b.height <= self.tip(), "block not finalized locally");
            return Ok(b.height);
        }
        match v.as_str() {
            Some("latest" | "safe" | "finalized") => Ok(self.tip()),
            Some("earliest") => Ok(self
                .state
                .archive
                .as_ref()
                .and_then(History::first)
                .unwrap_or_else(|| self.state.first())),
            Some("pending") => Err(invalid("only finalized state is available")),
            _ => quantity(v),
        }
    }

    pub fn handle(&self, input: Value) -> Option<Value> {
        match input {
            Value::Array(batch) => {
                if batch.is_empty() || batch.len() > 1024 {
                    return Some(error(&Value::Null, -32600, "invalid batch size"));
                }
                let out: Vec<_> = batch
                    .iter()
                    .filter_map(|request| self.one(request))
                    .collect();
                (!out.is_empty()).then_some(Value::Array(out))
            }
            v => self.one(&v),
        }
    }

    fn one(&self, v: &Value) -> Option<Value> {
        let id = &v["id"];
        let method = v["method"].as_str();
        if v["jsonrpc"] != "2.0"
            || method.is_none()
            || !(id.is_null() || id.is_string() || id.is_number())
        {
            return Some(error(&Value::Null, -32600, "invalid request"));
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let params = match v.get("params") {
                None => &[][..],
                Some(Value::Array(a)) => a.as_slice(),
                _ => return Err(invalid("expected positional parameters")),
            };
            self.dispatch(method.unwrap(), params)
        }));
        v.get("id")?;
        Some(match result {
            Err(_) => error(id, -32603, "internal error"),
            Ok(Ok(value)) => json!({"jsonrpc":"2.0","id":id,"result":value}),
            Ok(Err(e)) => {
                if let Some(Revert(bytes)) = e.downcast_ref::<Revert>() {
                    json!({"jsonrpc":"2.0","id":id,"error":{"code":3,"message":"execution reverted","data":data(bytes)}})
                } else {
                    let code = e.downcast_ref::<Fault>().map_or(-32000, |f| f.0);
                    error(id, code, &format!("{e:#}"))
                }
            }
        })
    }

    fn dispatch(&self, m: &str, p: &[Value]) -> Result<Value> {
        let arity = match m {
            "eth_chainId"
            | "eth_blockNumber"
            | "net_version"
            | "web3_clientVersion"
            | "adn_getArchiveRange" => 0..=0,
            "eth_getCode"
            | "eth_getBalance"
            | "eth_getTransactionCount"
            | "eth_call"
            | "eth_estimateGas"
            | "debug_traceBlockByNumber"
            | "debug_traceBlockByHash"
            | "debug_traceTransaction" => 1..=2,
            "debug_traceCall" => 2..=3,
            "eth_getStorageAt" => 2..=3,
            "eth_getBlockByNumber"
            | "eth_getBlockByHash"
            | "eth_getTransactionByBlockHashAndIndex"
            | "eth_getTransactionByBlockNumberAndIndex" => 2..=2,
            "eth_getBlockTransactionCountByHash"
            | "eth_getBlockTransactionCountByNumber"
            | "eth_getTransactionReceipt"
            | "eth_getBlockReceipts"
            | "eth_getTransactionByHash"
            | "eth_getLogs"
            | "eth_sendRawTransaction"
            | "adn_getProposerContext" => 1..=1,
            _ => return Err(fault(-32601, "method not found")),
        };
        if !arity.contains(&p.len()) {
            return Err(invalid("incorrect parameter count"));
        }
        match m {
            "web3_clientVersion" => Ok(json!(concat!(
                "avalanche-defi-node/",
                env!("CARGO_PKG_VERSION")
            ))),
            "eth_chainId" => Ok(json!(q(self.net.config().chain_id))),
            "net_version" => Ok(json!(self.net.config().chain_id.to_string())),
            "eth_blockNumber" => Ok(json!(q(self.tip()))),
            "adn_getArchiveRange" => {
                let history = self.history()?;
                let latest = self.tip();
                let first = history.first().filter(|h| *h <= latest);
                Ok(
                    json!({"firstBlock":first.map(q),"firstState":q(self.state.first()),"latest":q(latest)}),
                )
            }
            "adn_getProposerContext" => self.proposer_context(self.height(&p[0])?),
            "eth_getCode" | "eth_getBalance" | "eth_getTransactionCount" | "eth_getStorageAt" => {
                self.read(m, p)
            }
            "eth_getLogs" => self.logs(&p[0]),
            "eth_sendRawTransaction" => {
                let raw = hex::decode(digits(&p[0])?)
                    .map_err(|_| invalid("invalid signed transaction"))?;
                let sent = self
                    .tx
                    .as_ref()
                    .context("network disabled")?
                    .submit(&[&raw])?;
                Ok(json!(data(&sent.hash)))
            }
            "eth_call"
            | "eth_estimateGas"
            | "debug_traceBlockByNumber"
            | "debug_traceBlockByHash"
            | "debug_traceTransaction"
            | "debug_traceCall" => execute::dispatch(self, m, p),
            _ => chain::dispatch(self, m, p),
        }
    }

    fn read(&self, m: &str, p: &[Value]) -> Result<Value> {
        let a = bytes::<20>(&p[0])?;
        let tag = if m == "eth_getStorageAt" { 2 } else { 1 };
        let height = if let Some(v) = p.get(tag) {
            self.height(v)?
        } else {
            self.tip()
        };
        ensure!(height <= self.tip(), "height not ready");
        let state = self
            .state
            .pin(height)
            .context("state outside retained range")?;
        if m == "eth_getStorageAt" {
            return Ok(json!(data(&state.slot(&a, &slot(&p[1])?)?)));
        }
        let account = state.account(&a)?.unwrap_or_default();
        Ok(match m {
            "eth_getBalance" => json!(format!("{:#x}", U256::from_be_bytes(account.balance))),
            "eth_getTransactionCount" => json!(q(account.nonce)),
            "eth_getCode" => json!(data(
                &state
                    .view
                    .code(&account.code_hash)?
                    .context("missing runtime code")?
            )),
            _ => bail!("unknown state operation"),
        })
    }

    fn logs(&self, v: &Value) -> Result<Value> {
        let o = v
            .as_object()
            .ok_or_else(|| invalid("expected log filter"))?;
        if o.keys().any(|k| {
            !matches!(
                k.as_str(),
                "fromBlock" | "toBlock" | "blockHash" | "address" | "topics"
            )
        }) {
            return Err(invalid("unknown log filter field"));
        }
        let tip = self.state.views.latest().height();
        let (first, last) = if let Some(hash) = o.get("blockHash") {
            if o.contains_key("fromBlock") || o.contains_key("toBlock") {
                return Err(invalid("blockHash conflicts with range"));
            }
            let hash = bytes(hash)?;
            let height = if let Some(r) = self.state.recent.find(|b| b.hash == hash) {
                r.block.height
            } else {
                self.history()?
                    .block_by_hash(hash)?
                    .context("unknown block hash")?
                    .height
            };
            (height, height)
        } else {
            let resolve = |k: &str| match o.get(k) {
                Some(x) if x != "latest" && x != "safe" && x != "finalized" => self.height(x),
                _ => Ok(tip),
            };
            (resolve("fromBlock")?, resolve("toBlock")?)
        };
        ensure!(
            first <= last && last <= tip,
            "invalid or unavailable log range"
        );
        let mut filter = LogFilter::default();
        if let Some(a) = o.get("address") {
            filter.addresses = match a {
                Value::Array(items) => items.iter().map(bytes::<20>).collect::<Result<_>>()?,
                _ => vec![bytes(a)?],
            };
        }
        if let Some(t) = o.get("topics") {
            let topics = t.as_array().ok_or_else(|| invalid("invalid topics"))?;
            if topics.len() > 4 {
                return Err(invalid("too many topics"));
            }
            for entry in topics {
                filter.topics.push(match entry {
                    Value::Null => vec![],
                    Value::Array(items) if items.iter().any(Value::is_null) => vec![],
                    Value::Array(items) => items.iter().map(bytes::<32>).collect::<Result<_>>()?,
                    _ => vec![bytes(entry)?],
                });
            }
        }
        let mut output = vec![];
        let mut size = 0;
        let mut emit = |b: &Block, r: &StoredReceipt, index: u32, l: &Log| -> Result<()> {
            size += 700 + 2 * l.data.len() + 70 * l.topics.len();
            ensure!(
                size < 64 * 1024 * 1024,
                "log result too large, request smaller ranges"
            );
            output.push(log_json(b, r, index, l));
            Ok(())
        };
        let mut start = first;
        if let Some(h) = &self.state.archive {
            if let Some((end, _)) = h.head().filter(|(end, _)| *end >= first) {
                let mut current: Option<Block> = None;
                let through = last.min(end);
                h.visit_logs(first, through, &filter, |r, index, l| {
                    if current.as_ref().is_none_or(|b| b.height != r.height) {
                        current = Some(self.block(r.height)?);
                    }
                    emit(current.as_ref().unwrap(), r, index, l)
                })?;
                start = through.saturating_add(1);
            }
        }
        // Never turn a missing block into an apparently empty log range.
        for n in start..=last {
            let results = self
                .state
                .recent
                .find(|b| b.height == n)
                .context("logs outside recent window")?;
            for row in results.rows()? {
                for (i, log) in row.receipt.logs.iter().enumerate() {
                    if filter.matches(log) {
                        emit(&results.block, &row, row.first_log + u32::try_from(i)?, log)?;
                    }
                }
            }
        }
        Ok(Value::Array(output))
    }

    fn proposer_context(&self, n: u64) -> Result<Value> {
        let b = self.block(n)?;
        let wrapper = follower::pvm::parse(&b.wrapped).context("invalid proposer wrapper")?;
        ensure!(
            wrapper.id == b.id && wrapper.parent == b.parent_id && wrapper.inner == b.inner,
            "inconsistent proposer wrapper"
        );
        let signer = follower::pvm::signer(&wrapper, &self.net.config().blockchain_id.0)
            .map_err(anyhow::Error::msg)?;
        let turn = follower::pvm::slot(b.parent_proposer_time, wrapper.ts);
        let weights = b
            .validators
            .iter()
            .map(|(id, w)| json!({"nodeId":data(id),"weight":q(*w)}))
            .collect::<Vec<_>>();
        Ok(
            json!({"height":q(b.height),"blockHash":data(&b.hash),"id":data(&b.id),"parentId":data(&b.parent_id),
            "proposer":signer.map(|id|data(&id)), "slot":q(turn), "timestamp":q(wrapper.ts), "pHeight":q(wrapper.p_height), "parentPHeight":q(b.p_height),"parentProposerTime":q(b.parent_proposer_time),
            "validators":weights,"wrapper":data(&b.wrapped)}),
        )
    }
}

fn log_json(b: &Block, r: &StoredReceipt, index: u32, log: &Log) -> Value {
    json!({"removed":false,"address":data(&log.address),"topics":log.topics.iter().map(|t|data(t)).collect::<Vec<_>>(),
        "data":data(&log.data),"blockHash":data(&b.hash),"blockNumber":q(b.height),"transactionIndex":q(r.index as u64),
        "transactionHash":data(&r.receipt.hash),"logIndex":q(index as u64)})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_index_is_normalized_once() {
        assert_eq!(
            slot(&json!("0x1")).unwrap(),
            slot(&json!(format!("0x01{:062x}", 1))).unwrap()
        );
        assert!(slot(&json!("0x")).is_err());
        assert!(slot(&json!(format!("0x1{:064x}", 1))).is_err());
        assert!(quantity(&json!("0x01")).is_err());
    }

    #[test]
    fn first_retained_trace_after_restart() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("db");
        crate::snapshot::tests::fixture(&path)?;
        let db = store::Store::open(store::Config::existing(&path)?)?;
        let state = State::new(db.finalized(), Some(History::open(path.join("archive"))?))?;
        let rpc = Rpc::new(state, Net::Mainnet, path, None);
        let response=rpc.handle(json!([
            {"jsonrpc":"2.0","id":1,"method":"debug_traceBlockByNumber","params":["earliest",{"tracer":"callTracer"}]},
            {"jsonrpc":"2.0","method":"eth_blockNumber"},
            {"jsonrpc":"2.0","id":2,"method":"eth_getLogs","params":[{"fromBlock":"earliest","toBlock":"latest"}]},
            {"jsonrpc":"2.0","id":3,"method":"eth_getBalance","params":[data(&[0;20]),"0x1"]},
            {"jsonrpc":"2.0","id":4,"method":"eth_getBlockByNumber","params":["0x4",false]},
            {"jsonrpc":"2.0","id":5,"method":"eth_getLogs","params":[{"address":"0xabc"}]}
        ])).unwrap();
        assert_eq!(response.as_array().unwrap().len(), 5);
        assert_eq!(response[0]["result"], json!([]), "{response}");
        assert_eq!(response[1]["result"], json!([]));
        assert_eq!(response[2]["result"], "0x0");
        assert!(response[3].get("result").unwrap().is_null());
        assert_eq!(response[4]["error"]["code"], -32602);
        drop(rpc);
        db.close()?;
        Ok(())
    }
}
