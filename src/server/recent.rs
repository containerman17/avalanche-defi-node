//! Recent finalized execution results belong to HTTP. Firewood retains only state.
use anyhow::{Context, Result};
use history::{Block, Receipt, StoredReceipt};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, OnceLock},
};

const WINDOW: usize = 256;

pub(crate) struct Results {
    pub block: Block,
    pub receipts: Vec<Receipt>,
}

impl Results {
    pub fn rows(&self) -> Result<Vec<StoredReceipt>> {
        let mut first_log = 0u32;
        self.receipts
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let row = StoredReceipt {
                    height: self.block.height,
                    index: i.try_into()?,
                    first_log,
                    receipt: r.clone(),
                };
                first_log = first_log
                    .checked_add(r.logs.len().try_into()?)
                    .context("log index overflow")?;
                Ok(row)
            })
            .collect()
    }
}

#[derive(Default)]
pub(crate) struct Recent(OnceLock<Mutex<VecDeque<Arc<Results>>>>);

impl Recent {
    pub fn enable(&self) {
        self.0.get_or_init(Mutex::default);
    }

    pub fn enabled(&self) -> bool {
        self.0.get().is_some()
    }

    pub fn publish(&self, results: &Arc<Results>) {
        if let Some(window) = self.0.get() {
            let mut blocks = window.lock().unwrap();
            if blocks.len() == WINDOW {
                blocks.pop_front();
            }
            blocks.push_back(results.clone());
        }
    }

    pub fn find(&self, matches: impl Fn(&Block) -> bool) -> Option<Arc<Results>> {
        self.0
            .get()?
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|r| matches(&r.block))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{rpc::Rpc, server::State};
    use alloy_primitives::{hex, Bytes};
    use sae::{
        header::{decode_block, encode_block, CHeader},
        net::Net,
    };
    use serde_json::{json, Value};

    #[test]
    fn pruned_receipts_preserve_log_positions_and_expire() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("state");
        crate::snapshot::tests::fixture(&dir)?;
        let mut db = store::Store::open(store::Config::existing(&dir)?)?;
        let state = State::new(db.finalized(), None)?;
        let rpc = Rpc::new(state.clone(), Net::Mainnet, dir, None);
        let header = CHeader {
            number: 4,
            parent_hash: db.block_hash().into(),
            ..Default::default()
        };
        let tx = Bytes::from_static(&hex!("02d082a86a80036482cf08808080c0800101"));
        let inner = encode_block(&header, &[tx], 0, &[]);
        let hash = header.hash().0;
        let tx_hash = decode_block(&inner)?.txs[0].hash.0;
        let logs = [1, 2]
            .into_iter()
            .map(|i| history::Log {
                address: [i; 20],
                topics: vec![[i; 32]],
                data: vec![i],
            })
            .collect();
        let results = Arc::new(Results {
            block: Block {
                hash,
                height: 4,
                inner,
                base_fee: 15,
                ..Default::default()
            },
            receipts: vec![Receipt {
                hash: tx_hash,
                status: true,
                gas_used: 53000,
                cumulative_gas_used: 53000,
                logs,
            }],
        });
        db.publish_final(
            &store::BlockWrites {
                height: 4,
                block_hash: hash,
                ..Default::default()
            },
            None,
            [0; 5],
            |_| {
                state.recent.publish(&results);
                Ok(())
            },
        )?;
        let request = |method: &str, arg: Value| {
            rpc.handle(json!({
                "jsonrpc":"2.0", "id":1, "method":method, "params":[arg]
            }))
            .unwrap()
        };
        let by_hash = json!(hex::encode_prefixed(hash));
        let response = request("eth_getBlockReceipts", by_hash.clone());
        assert_eq!(response["result"][0]["gasUsed"], "0xcf08", "{response}");
        for selector in [json!({"blockHash":by_hash}), json!("0x4"), json!("latest")] {
            assert_eq!(request("eth_getBlockReceipts", selector), response);
        }
        let filtered = request(
            "eth_getLogs",
            json!({"blockHash":by_hash,"topics":[hex::encode_prefixed([2;32])]}),
        );
        assert_eq!(
            filtered["result"],
            json!([response["result"][0]["logs"][1]])
        );
        assert_eq!(filtered["result"][0]["logIndex"], "0x1");
        assert!(request("eth_getLogs", json!({"fromBlock":"0x3"}))
            .get("error")
            .is_some());
        for n in 5..5 + WINDOW as u64 {
            state.recent.publish(&Arc::new(Results {
                block: Block {
                    height: n,
                    ..Default::default()
                },
                receipts: vec![],
            }));
        }
        assert_eq!(
            request("eth_getBlockReceipts", by_hash).get("result"),
            Some(&Value::Null)
        );
        assert!(request("eth_getLogs", json!({})).get("error").is_some());
        drop(rpc);
        drop(state);
        db.close()?;
        Ok(())
    }
}
