//! Read-only historical execution. The selected post-state serves a call.
//! Replaying transactions always starts at the preceding finalized state.
use super::{bytes, data, q, quantity, Revert, Rpc};
use crate::server::Pinned;
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rpc_types_trace::geth::{CallConfig, GethDefaultTracingOptions, PreStateConfig};
use anyhow::{anyhow, bail, ensure, Context, Result};
use exec::exec::{CallMsg, CallOut, Executor, Trace, TxResult};
use node::base::{CodeCache, Hashes, Reads, StoreBase};
use sae::{
    header,
    state::{Base, Db},
};
use serde_json::{json, Value};
use std::{cell::LazyCell, panic::AssertUnwindSafe, sync::Arc};

const CALL_GAS: u64 = 50_000_000;

impl Reads for Pinned {
    fn account(&self, address: &store::Address) -> store::Result<Option<store::Account>> {
        self.account(address)
            .map_err(|e| store::Error::Corrupt(format!("{e:#}")))
    }

    fn storage(&self, address: &store::Address, slot: &store::H256) -> store::Result<store::H256> {
        self.slot(address, slot)
            .map_err(|e| store::Error::Corrupt(format!("{e:#}")))
    }

    fn code(&self, hash: &store::H256) -> store::Result<Option<Arc<[u8]>>> {
        let code = self
            .view
            .code(hash)?
            .ok_or_else(|| store::Error::Corrupt(format!("missing bytecode {}", data(hash))))?;
        Ok(Some(code))
    }
}

fn with_base<T>(
    rpc: &Rpc,
    block: &history::Block,
    at: u64,
    run: impl FnOnce(StoreBase<'_, Pinned>) -> Result<T>,
) -> Result<T> {
    ensure!(block.height <= rpc.tip(), "block is not finalized");
    let pinned = rpc
        .state
        .pin(at)
        .with_context(|| format!("state unavailable at block {at}"))?;
    if pinned.view.height() == at {
        let expected = if at == block.height {
            block.hash
        } else {
            block.parent_hash
        };
        ensure!(
            pinned.view.block_hash() == expected,
            "state identity mismatch at block {at}"
        );
    }
    let history = rpc.history()?;
    // The first 256 archived blocks can need BLOCKHASH before the retained range.
    let context = LazyCell::new(|| crate::snapshot::context(&rpc.dir));
    let hashes = Hashes {
        known: Default::default(),
        fallback: Box::new(|n| {
            if let Some(b) = history.block(n)? {
                return Ok(B256::from(b.hash));
            }
            let (height, headers, _) = context
                .as_ref()
                .map_err(|e| anyhow!("missing BLOCKHASH replay context: {e:#}"))?;
            ensure!(
                history.first() == height.checked_add(1),
                "wrong BLOCKHASH replay boundary"
            );
            let first = history
                .block(height + 1)?
                .context("missing first archived block")?;
            ensure!(
                headers[height].hash().0 == first.parent_hash,
                "BLOCKHASH replay parent mismatch"
            );
            Ok(headers
                .get(&n)
                .context("missing BLOCKHASH predecessor")?
                .hash())
        }),
    };
    if block.height > 0 {
        hashes.put(block.height - 1, B256::from(block.parent_hash));
    }
    let codes = CodeCache::default();
    // SAE's database trait is infallible. StoreBase raises a panic on I/O
    // failure. Never substitute zero for missing code, state or block hashes.
    std::panic::catch_unwind(AssertUnwindSafe(|| {
        run(StoreBase {
            store: &pinned,
            hashes: &hashes,
            codes: &codes,
        })
    }))
    .map_err(|e| {
        let text = e
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| e.downcast_ref::<&str>().copied());
        anyhow!(
            "historical execution failed at {at}: {}",
            text.unwrap_or("executor panic")
        )
    })?
}

fn fields(val: &Value, allowed: &[&str]) -> Result<()> {
    for k in val.as_object().context("expected JSON object")?.keys() {
        ensure!(allowed.contains(&k.as_str()), "unsupported option {k}");
    }
    Ok(())
}

fn tracer(options: Option<&Value>) -> Result<Trace> {
    let empty = json!({});
    let opts = options.filter(|o| !o.is_null()).unwrap_or(&empty);
    let Some(name) = opts.get("tracer").filter(|v| !v.is_null()) else {
        fields(
            opts,
            &[
                "enableMemory",
                "disableStack",
                "disableStorage",
                "enableReturnData",
            ],
        )?;
        ensure!(
            opts["enableMemory"] != true && opts["enableReturnData"] != true,
            "per-step memory and return data snapshots are unsupported"
        );
        return Ok(Trace::Struct(serde_json::from_value::<
            GethDefaultTracingOptions,
        >(opts.clone())?));
    };
    fields(opts, &["tracer", "tracerConfig"])?;
    let config = opts
        .get("tracerConfig")
        .filter(|o| !o.is_null())
        .unwrap_or(&empty);
    Ok(match name.as_str().context("tracer must be a string")? {
        "callTracer" => {
            fields(config, &["onlyTopCall", "withLog"])?;
            Trace::Call(serde_json::from_value::<CallConfig>(config.clone())?)
        }
        "prestateTracer" => {
            fields(config, &["diffMode", "disableCode", "disableStorage"])?;
            Trace::PreState(serde_json::from_value::<PreStateConfig>(config.clone())?)
        }
        "noopTracer" => {
            fields(config, &[])?;
            Trace::Noop
        }
        _ => bail!("unsupported tracer {name}"),
    })
}

fn amount(input: &Value) -> Result<U256> {
    let hex = input
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .context("expected hex quantity")?;
    ensure!(
        !hex.is_empty()
            && (hex.len() == 1 || !hex.starts_with('0'))
            && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid quantity"
    );
    Ok(U256::from_str_radix(hex, 16)?)
}

fn message(obj: &Value, base_fee: u64, chain: u64) -> Result<(CallMsg, u128)> {
    fields(
        obj,
        &[
            "from",
            "to",
            "gas",
            "value",
            "data",
            "input",
            "gasPrice",
            "maxFeePerGas",
            "maxPriorityFeePerGas",
            "chainId",
        ],
    )?;
    let get = |k: &str| obj.get(k).filter(|v| !v.is_null());
    if let Some(id) = get("chainId") {
        ensure!(quantity(id)? == chain, "wrong chainId");
    }
    let addr = |v: &Value| Ok::<_, anyhow::Error>(Address::from(bytes::<20>(v)?));
    let decode = |v: &Value| {
        let raw = v
            .as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .context("expected hex call data")?;
        Ok::<_, anyhow::Error>(Bytes::from(alloy_primitives::hex::decode(raw)?))
    };
    let input = get("input").map(decode).transpose()?;
    let data = get("data").map(decode).transpose()?;
    if let (Some(a), Some(b)) = (&input, &data) {
        ensure!(a == b, "data and input differ");
    }
    let price = |k| {
        get(k)
            .map(|v| u128::try_from(amount(v)?).context("gas price overflow"))
            .transpose()
    };
    let (gas_price, cap) = if let Some(cap) = price("maxFeePerGas")? {
        ensure!(
            get("gasPrice").is_none(),
            "gasPrice conflicts with maxFeePerGas"
        );
        let tip = price("maxPriorityFeePerGas")?.unwrap_or(0);
        ensure!(tip <= cap, "maxPriorityFeePerGas exceeds maxFeePerGas");
        (cap.min(tip.saturating_add(u128::from(base_fee))), cap)
    } else {
        ensure!(
            get("maxPriorityFeePerGas").is_none(),
            "maxPriorityFeePerGas requires maxFeePerGas"
        );
        let price = price("gasPrice")?.unwrap_or(0);
        (price, price)
    };
    let gas = get("gas").map(quantity).transpose()?.unwrap_or(CALL_GAS);
    ensure!(gas <= CALL_GAS, "call gas exceeds {CALL_GAS}");
    Ok((
        CallMsg {
            from: get("from").map(addr).transpose()?.unwrap_or_default(),
            to: get("to").map(addr).transpose()?,
            gas,
            gas_price,
            value: get("value").map(amount).transpose()?.unwrap_or_default(),
            data: input.or(data).unwrap_or_default(),
        },
        cap,
    ))
}

fn success(out: &CallOut) -> Result<()> {
    if out.revert {
        return Err(anyhow::Error::new(Revert(out.output.to_vec())));
    }
    if let Some(reason) = &out.halt {
        bail!("execution halted: {reason}");
    }
    Ok(())
}

fn simulate<B: Base>(
    net: sae::net::Net,
    header: &header::CHeader,
    base_fee: u64,
    base: B,
    method: &str,
    obj: &Value,
    trace: Trace,
) -> Result<Value> {
    let config = net.config();
    let (mut msg, fee_cap) = message(obj, base_fee, config.chain_id)?;
    if method == "eth_estimateGas" && fee_cap > 0 {
        let balance = base
            .account(msg.from)
            .map(|(a, _)| a.balance)
            .unwrap_or_default();
        let available = balance
            .checked_sub(msg.value)
            .context("insufficient funds for value")?;
        let affordable = available / U256::from(fee_cap);
        if affordable < U256::from(msg.gas) {
            msg.gas = affordable.to::<u64>();
        }
    }
    let mut ex = Executor::open(config, Db::new(base));
    ex.set_coreth();
    ex.sae = true;
    let h = header.exec_header(base_fee);
    if matches!(trace, Trace::Struct(_)) {
        ex.set_trace(Trace::Off);
        check_cost(&trace, ex.call(&h, &msg)?.gas_used)?;
    }
    ex.set_trace(trace);
    let out = ex.call(&h, &msg)?;
    if method == "debug_traceCall" {
        return Ok(serde_json::from_str(&out.trace_json)?);
    }
    success(&out)?;
    if method == "eth_call" {
        return Ok(Value::String(data(&out.output)));
    }
    // Every returned upper bound has succeeded on this exact post-state.
    let mut high = msg.gas;
    let mut low = out.gas_used.saturating_sub(1);
    while high > low + 1 {
        msg.gas = low + (high - low) / 2;
        let probe = ex.call(&h, &msg)?;
        if !probe.revert && probe.halt.is_none() {
            high = msg.gas;
        } else {
            low = msg.gas;
        }
    }
    Ok(Value::String(q(high)))
}

// The step logger takes snapshots at each opcode. A gas bound is needed
// before building the trace because a response-size check alone runs too late.
fn check_cost(trace: &Trace, gas: u64) -> Result<()> {
    if matches!(trace, Trace::Struct(_)) {
        ensure!(
            gas <= 250_000,
            "step logs limited to 250000 execution gas; select callTracer for larger requests"
        );
    }
    Ok(())
}

fn matches_receipt(tx: &TxResult, receipt: &history::Receipt) -> bool {
    tx.hash.0 == receipt.hash
        && tx.status == receipt.status
        && tx.gas_used == receipt.gas_used
        && tx.cumulative_gas_used == receipt.cumulative_gas_used
        && tx.receipt.logs().len() == receipt.logs.len()
        && tx.receipt.logs().iter().zip(&receipt.logs).all(|(a, b)| {
            a.address.0 .0 == b.address
                && a.data.data.as_ref() == b.data
                && a.data
                    .topics()
                    .iter()
                    .map(|x| x.0)
                    .eq(b.topics.iter().copied())
        })
}

fn replay(
    rpc: &Rpc,
    b: history::Block,
    tx: Option<(u32, store::H256)>,
    trace: Trace,
) -> Result<Value> {
    let n = b.height;
    let parent = n.checked_sub(1).context("genesis replay is unsupported")?;
    ensure!(n <= rpc.tip(), "block is not finalized");
    check_cost(&trace, b.gas_consumed)?;
    let blk = header::decode_block(&b.inner)?;
    ensure!(
        blk.header.number == n && blk.hash.0 == b.hash && blk.header.parent_hash.0 == b.parent_hash,
        "archived block identity mismatch at {n}"
    );
    if let Some((i, hash)) = tx {
        ensure!(
            blk.txs.get(i as usize).is_some_and(|t| t.hash.0 == hash),
            "transaction index mismatch at {n}"
        );
    }
    let receipts = rpc
        .history()?
        .receipts(n)?
        .context("archived receipts unavailable")?;
    ensure!(
        receipts.len() == blk.txs.len(),
        "receipt count mismatch at {n}"
    );
    let txs = with_base(rpc, &b, parent, |base| {
        let out = sae::run::execute_traced(rpc.net, &blk, b.base_fee, b.parent_time, base, trace)?;
        ensure!(
            out.gas_consumed == b.gas_consumed,
            "replay gas mismatch at {n}"
        );
        Ok(out.result.txs)
    })?;
    ensure!(txs.len() == receipts.len(), "replay count mismatch at {n}");
    for (i, (t, r)) in txs.iter().zip(&receipts).enumerate() {
        ensure!(
            matches_receipt(t, &r.receipt),
            "replay receipt mismatch at {n} transaction {i}"
        );
    }
    if let Some((i, _)) = tx {
        return Ok(serde_json::from_str(&txs[i as usize].trace_json)?);
    }
    let mut results = Vec::with_capacity(txs.len());
    for t in txs {
        let trace: Value = serde_json::from_str(&t.trace_json)?;
        results.push(json!({"txHash":data(&t.hash.0), "result":trace}));
    }
    Ok(Value::Array(results))
}

pub(super) fn dispatch(rpc: &Rpc, method: &str, p: &[Value]) -> Result<Value> {
    let history = rpc.history()?;
    match method {
        "eth_call" | "debug_traceCall" | "eth_estimateGas" => {
            let trace = if method == "debug_traceCall" {
                tracer(p.get(2))?
            } else {
                Trace::Off
            };
            let n = if let Some(tag) = p.get(1) {
                rpc.height(tag)?
            } else {
                rpc.tip()
            };
            let b = rpc.block(n)?;
            let (h, hash) = header::decode_head(&b.inner)?;
            ensure!(
                h.number == n && hash.0 == b.hash && h.parent_hash.0 == b.parent_hash,
                "archived header mismatch at {n}"
            );
            with_base(rpc, &b, n, |base| {
                simulate(rpc.net, &h, b.base_fee, base, method, &p[0], trace)
            })
        }
        "debug_traceBlockByNumber" => {
            replay(rpc, rpc.block(rpc.height(&p[0])?)?, None, tracer(p.get(1))?)
        }
        "debug_traceBlockByHash" => {
            let b = history
                .block_by_hash(bytes(&p[0])?)?
                .context("unknown block")?;
            replay(rpc, b, None, tracer(p.get(1))?)
        }
        "debug_traceTransaction" => {
            let hash = bytes(&p[0])?;
            let r = history.transaction(hash)?.context("unknown transaction")?;
            replay(
                rpc,
                rpc.block(r.height)?,
                Some((r.index, hash)),
                tracer(p.get(1))?,
            )
        }
        _ => bail!("unsupported execution method"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sae::{
        net::Net,
        state::{Acct, MapBase, Prestate},
    };

    fn run(code: &str, method: &str, gas: u64, options: Value) -> Result<Value> {
        let net = Net::Mainnet;
        let to = Address::new([0x22; 20]);
        let mut pre = Prestate::default();
        pre.accounts.insert(Address::ZERO, Acct::default());
        pre.accounts.insert(
            to,
            Acct {
                code: alloy_primitives::hex::decode(code)?.into(),
                ..Default::default()
            },
        );
        let header = header::CHeader {
            number: 7,
            time: net.helicon() + 1,
            gas_limit: 1_000_000,
            ..Default::default()
        };
        let trace = if method == "debug_traceCall" {
            tracer(Some(&options))?
        } else {
            Trace::Off
        };
        simulate(
            net,
            &header,
            123,
            MapBase::new(pre, None),
            method,
            &json!({"to":to, "gas":q(gas)}),
            trace,
        )
    }

    #[test]
    fn call_returns_execution_fee_and_exact_revert_data() -> Result<()> {
        let word = data(&U256::from(123).to_be_bytes::<32>());
        let code = "4860005260206000f3";
        assert_eq!(run(code, "eth_call", 100_000, Value::Null)?, word);
        let gas = quantity(&run(code, "eth_estimateGas", 100_000, Value::Null)?)?;
        assert_eq!(run(code, "eth_call", gas, Value::Null)?, word);
        assert!(run(code, "eth_call", gas - 1, Value::Null).is_err());
        let opts = json!({"tracer":"callTracer","tracerConfig":{"onlyTopCall":true}});
        let result = run(code, "debug_traceCall", 100_000, opts.clone())?;
        assert_eq!(result["output"], word);
        let revert = "4860005260206000fd";
        let err = run(revert, "eth_call", 100_000, Value::Null).unwrap_err();
        assert_eq!(data(&err.downcast_ref::<Revert>().unwrap().0), word);
        assert_eq!(
            run(revert, "debug_traceCall", 100_000, opts)?["error"],
            "execution reverted"
        );
        let steps = run(code, "debug_traceCall", 100_000, Value::Null)?;
        assert_eq!(steps["structLogs"][0]["op"], "BASEFEE");
        Ok(())
    }

    #[test]
    fn unsupported_call_and_tracer_settings_fail() {
        for opts in [
            json!({"tracer":"other"}),
            json!({"tracer":"callTracer","tracerConfig":{"diffMode":true}}),
            json!({"stateOverrides":{}}),
        ] {
            assert!(tracer(Some(&opts)).is_err());
        }
        for obj in [
            json!({"input":"0x11","data":"0x22"}),
            json!({"value":"0x010"}),
            json!({"gasPrice":"0x1","maxFeePerGas":"0x2"}),
            json!({"accessList":[]}),
        ] {
            assert!(message(&obj, 1, 43114).is_err());
        }
    }
}
