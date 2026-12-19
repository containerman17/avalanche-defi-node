//! Ethereum block identities are inner C-Chain header hashes. A ProposerVM
//! wrapper and a later settlement header both name different things.
use super::{bytes, data, invalid, log_json, q, quantity, Rpc};
use alloy_primitives::{Bloom, BloomInput};
use anyhow::{ensure, Context, Result};
use block::Tx;
use history::{Block, StoredReceipt};
use sae::header::{decode_block, CBlock};
use serde_json::{json, Value};

fn decoded(b: &Block) -> Result<CBlock> {
    let c = decode_block(&b.inner)?;
    ensure!(
        c.hash.0 == b.hash && c.header.number == b.height,
        "archived block identity mismatch"
    );
    Ok(c)
}

fn effective_price(tx: &Tx, base_fee: u64) -> String {
    let price = if tx.tx_type == 2 {
        tx.gas_price
            .min(tx.gas_tip.saturating_add(u128::from(base_fee)))
    } else {
        tx.gas_price
    };
    format!("{price:#x}")
}

fn transaction(b: &Block, tx: &Tx, index: u64) -> Result<Value> {
    let mut out = json!({
        "blockHash": data(&b.hash),
        "blockNumber": q(b.height),
        "transactionIndex": q(index),
        "type": q(tx.tx_type.into()),
        "from": tx.sender.context("unrecovered transaction sender")?,
        "to": tx.to,
        "hash": tx.hash,
        "input": data(&tx.input),
        "nonce": q(tx.nonce),
        "value": tx.value,
        "gas": q(tx.gas_limit),
        "gasPrice": effective_price(tx, b.base_fee),
        "r": tx.r,
        "s": tx.s,
        "v": q(tx.v),
    });
    if let Some(id) = tx.chain_id {
        out["chainId"] = json!(q(id));
    }
    if tx.tx_type != 0 {
        out["yParity"] = json!(q(tx.recid.into()));
        out["accessList"] = Value::Array(
            tx.access_list
                .iter()
                .map(|item| json!({"address": item.address, "storageKeys": item.storage_keys}))
                .collect(),
        );
    }
    if tx.tx_type == 2 {
        out["maxPriorityFeePerGas"] = json!(format!("{:#x}", tx.gas_tip));
        out["maxFeePerGas"] = json!(format!("{:#x}", tx.gas_price));
    }
    Ok(out)
}

fn block(b: &Block, c: &CBlock, full: bool) -> Result<Value> {
    let mut txs = Vec::with_capacity(c.txs.len());
    for (i, tx) in c.txs.iter().enumerate() {
        txs.push(if full {
            transaction(b, tx, i as u64)?
        } else {
            json!(tx.hash)
        });
    }
    // Preserve the signed header verbatim, including its delayed state and
    // receipt commitments and its upper bound on the base fee.
    let h = &c.header;
    let mut out = json!({
        "number": q(h.number),
        "hash": c.hash,
        "parentHash": h.parent_hash,
        "nonce": h.nonce,
        "mixHash": h.mix_digest,
        "sha3Uncles": h.uncle_hash,
        "logsBloom": h.bloom,
        "stateRoot": h.root,
        "miner": h.coinbase,
        "difficulty": h.difficulty,
        "extraData": h.extra,
        "gasLimit": q(h.gas_limit),
        "gasUsed": q(h.gas_used),
        "executionBaseFeePerGas": q(b.base_fee),
        "executionGasUsed": q(b.gas_consumed),
        "executionStateRoot": data(&b.root),
        "timestamp": q(h.time),
        "transactionsRoot": h.tx_hash,
        "receiptsRoot": h.receipt_hash,
        "extDataHash": h.ext_data_hash,
        "blockExtraData": c.ext_data,
        "size": q(b.inner.len() as u64),
        "uncles": [],
        "transactions": txs,
    });
    for (name, value) in [
        ("baseFeePerGas", h.base_fee),
        ("extDataGasUsed", h.ext_data_gas_used),
        ("blockGasCost", h.block_gas_cost),
    ] {
        if let Some(v) = value {
            out[name] = json!(v);
        }
    }
    for (name, value) in [
        ("blobGasUsed", h.blob_gas_used),
        ("excessBlobGas", h.excess_blob_gas),
        ("timestampMilliseconds", h.time_milliseconds),
        ("minDelayExcess", h.min_delay_excess),
        ("targetExponent", h.target_exponent),
        ("minPriceExponent", h.min_price_exponent),
        ("settledHeight", h.settled_height),
        ("settledGasUnix", h.settled_gas_unix),
        ("settledGasNumerator", h.settled_gas_numerator),
        ("settledExcess", h.settled_excess),
    ] {
        if let Some(v) = value {
            out[name] = json!(q(v));
        }
    }
    if let Some(root) = h.parent_beacon_root {
        out["parentBeaconBlockRoot"] = json!(root);
    }
    Ok(out)
}

fn receipt(b: &Block, tx: &Tx, row: &StoredReceipt) -> Result<Value> {
    let r = &row.receipt;
    ensure!(
        row.height == b.height && tx.hash.0 == r.hash,
        "receipt identity mismatch"
    );
    let from = tx.sender.context("unrecovered receipt sender")?;
    let mut logs = Vec::with_capacity(r.logs.len());
    let mut bloom = Bloom::ZERO;
    for (i, log) in r.logs.iter().enumerate() {
        bloom.accrue(BloomInput::Raw(&log.address));
        for topic in &log.topics {
            bloom.accrue(BloomInput::Raw(topic));
        }
        let index = row
            .first_log
            .checked_add(i.try_into()?)
            .context("log index overflow")?;
        logs.push(log_json(b, row, index, log));
    }
    Ok(json!({
        "blockHash": data(&b.hash),
        "blockNumber": q(row.height),
        "transactionIndex": q(row.index.into()),
        "transactionHash": tx.hash,
        "from": from,
        "to": tx.to,
        "contractAddress": tx.to.is_none().then(|| from.create(tx.nonce)),
        "type": q(tx.tx_type.into()),
        "status": q(r.status.into()),
        "gasUsed": q(r.gas_used),
        "cumulativeGasUsed": q(r.cumulative_gas_used),
        "effectiveGasPrice": effective_price(tx,b.base_fee),
        "logsBloom": bloom,
        "logs": logs,
    }))
}

fn select(rpc: &Rpc, selector: &Value, hash: bool) -> Result<Option<Block>> {
    let history = rpc.history()?;
    if hash {
        return Ok(history
            .block_by_hash(bytes::<32>(selector)?)?
            .filter(|b| b.height <= rpc.tip()));
    }
    let height = rpc.height(selector)?;
    if height > rpc.tip() {
        return Ok(None);
    }
    history.block(height)
}

fn block_receipts(rpc: &Rpc, selector: &Value) -> Result<Value> {
    if let Some(hash) = selector.get("blockHash") {
        if selector
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k != "blockHash" && k != "requireCanonical")
            || selector
                .get("requireCanonical")
                .is_some_and(|v| !v.is_boolean())
        {
            return Err(invalid("invalid block selector"));
        }
        bytes::<32>(hash)?;
        return block_receipts(rpc, hash);
    }
    let hash = selector.as_str().is_some_and(|s| s.len() == 66);
    let cached = if hash {
        let hash = bytes::<32>(selector)?;
        rpc.state.recent.find(|b| b.hash == hash)
    } else {
        let height = match selector.as_str() {
            Some("latest" | "safe" | "finalized") => rpc.state.views.latest().height(),
            _ => rpc.height(selector)?,
        };
        rpc.state.recent.find(|b| b.height == height)
    };
    let (b, rows) = if let Some(results) = cached {
        (results.block.clone(), results.rows()?)
    } else {
        if rpc.state.archive.is_none() {
            return Ok(Value::Null);
        }
        let Some(b) = select(rpc, selector, hash)? else {
            return Ok(Value::Null);
        };
        let rows = rpc
            .history()?
            .receipts(b.height)?
            .context("missing receipts")?;
        (b, rows)
    };
    let c = decoded(&b)?;
    ensure!(rows.len() == c.txs.len(), "receipt count mismatch");
    let mut out = Vec::with_capacity(rows.len());
    for (tx, row) in c.txs.iter().zip(&rows) {
        out.push(receipt(&b, tx, row)?);
    }
    Ok(Value::Array(out))
}

pub(super) fn dispatch(rpc: &Rpc, method: &str, p: &[Value]) -> Result<Value> {
    match (method, p) {
        ("eth_getBlockByNumber" | "eth_getBlockByHash", [selector, full]) => {
            let full = full
                .as_bool()
                .ok_or_else(|| invalid("expected full transaction flag"))?;
            let Some(b) = select(rpc, selector, method.ends_with("Hash"))? else {
                return Ok(Value::Null);
            };
            block(&b, &decoded(&b)?, full)
        }
        (
            "eth_getBlockTransactionCountByNumber" | "eth_getBlockTransactionCountByHash",
            [selector],
        ) => {
            let Some(b) = select(rpc, selector, method.ends_with("Hash"))? else {
                return Ok(Value::Null);
            };
            Ok(json!(q(decoded(&b)?.txs.len() as u64)))
        }
        (
            "eth_getTransactionByBlockNumberAndIndex" | "eth_getTransactionByBlockHashAndIndex",
            [selector, i],
        ) => {
            let i = quantity(i)?;
            let Some(b) = select(rpc, selector, method.ends_with("HashAndIndex"))? else {
                return Ok(Value::Null);
            };
            let c = decoded(&b)?;
            let Some(tx) = c.txs.get(usize::try_from(i)?) else {
                return Ok(Value::Null);
            };
            transaction(&b, tx, i)
        }
        ("eth_getTransactionByHash" | "eth_getTransactionReceipt", [hash]) => {
            let Some(row) = rpc.history()?.transaction(bytes::<32>(hash)?)? else {
                return Ok(Value::Null);
            };
            if row.height > rpc.tip() {
                return Ok(Value::Null);
            }
            let b = rpc.block(row.height)?;
            let c = decoded(&b)?;
            let tx = c
                .txs
                .get(row.index as usize)
                .context("transaction index outside block")?;
            ensure!(
                tx.hash.0 == row.receipt.hash && row.height == b.height,
                "bad transaction lookup"
            );
            if method == "eth_getTransactionReceipt" {
                receipt(&b, tx, &row)
            } else {
                transaction(&b, tx, row.index.into())
            }
        }
        ("eth_getBlockReceipts", [selector]) => block_receipts(rpc, selector),
        _ => Err(invalid("invalid chain method parameters")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use sae::header::{encode_block, CHeader};

    #[test]
    fn delayed_header_and_executed_receipt_keep_separate_fields() -> Result<()> {
        let header = CHeader {
            number: 102,
            root: B256::repeat_byte(1),
            receipt_hash: B256::repeat_byte(2),
            time: 1_800_000_000,
            base_fee: Some(U256::from(99)),
            parent_beacon_root: Some(B256::ZERO),
            time_milliseconds: Some(1_800_000_000_500),
            settled_height: Some(97),
            settled_gas_unix: Some(1_799_999_998),
            ..Default::default()
        };
        // A typed creation with a tip of 3 and a cap of 100.
        let raw = vec![
            2, 0xd0, 0x82, 0xa8, 0x6a, 0x80, 3, 100, 0x82, 0xcf, 8, 0x80, 0x80, 0x80, 0xc0, 0x80,
            1, 1,
        ];
        let b = Block {
            height: header.number,
            hash: header.hash().0,
            root: [9; 32],
            base_fee: 15,
            gas_consumed: 53_000,
            inner: encode_block(&header, &[raw.into()], 0, &[10]),
            ..Default::default()
        };
        let c = decoded(&b)?;
        let full = block(&b, &c, true)?;
        assert_eq!(CHeader::from_json(&full)?.hash(), header.hash());
        assert_eq!(full["baseFeePerGas"], "0x63");
        assert_eq!(full["stateRoot"], data(&[1; 32]));
        assert_eq!(full["executionStateRoot"], data(&[9; 32]));
        assert_eq!(full["executionBaseFeePerGas"], "0xf");
        assert_eq!(full["executionGasUsed"], "0xcf08");
        assert_eq!(full["receiptsRoot"], data(&[2; 32]));
        assert_eq!(full["blockExtraData"], "0x0a");
        let tx = &c.txs[0];
        assert_eq!(block(&b, &c, false)?["transactions"][0], data(&tx.hash.0));
        let body = &full["transactions"][0];
        assert_eq!(body["gasPrice"], "0x12");
        assert_eq!(body["value"], "0x0");
        assert_eq!(body["chainId"], "0xa86a");
        assert_eq!(body["accessList"], json!([]));
        assert_eq!(effective_price(tx, u64::MAX), "0x64");
        let log = history::Log {
            address: [3; 20],
            topics: vec![[4; 32]],
            data: vec![5],
        };
        let row = StoredReceipt {
            height: b.height,
            index: 0,
            first_log: 7,
            receipt: history::Receipt {
                status: true,
                hash: tx.hash.0,
                logs: vec![log.clone(), log],
                ..Default::default()
            },
        };
        let out = receipt(&b, tx, &row)?;
        assert_eq!(out["effectiveGasPrice"], "0x12");
        assert_eq!(out["blockNumber"], "0x66");
        assert_eq!(out["contractAddress"], json!(tx.sender.unwrap().create(0)));
        assert_eq!(out["logs"][1]["logIndex"], "0x8");
        assert_eq!(out["logs"][0]["blockHash"], data(&b.hash));
        let bloom: Bloom = serde_json::from_value(out["logsBloom"].clone())?;
        assert!(bloom.contains_input(BloomInput::Raw(&[3; 20])));
        assert!(bloom.contains_input(BloomInput::Raw(&[4; 32])));
        assert_eq!(full["logsBloom"], json!(Bloom::ZERO));
        Ok(())
    }
}
