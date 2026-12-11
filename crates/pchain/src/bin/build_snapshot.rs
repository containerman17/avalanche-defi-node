//! Builds a text snapshot of the primary network stakers from a stock node
//! API (read-only calls), pinned at a height.
//!
//!   build_snapshot <P-Chain API url> <network fuji|mainnet> [height] > net.txt
//!
//! Consistency: the stakers API has no height parameter. The final read is
//! bracketed: platform.getHeight before and after platform.getCurrentSupply
//! (which reports its own height) and platform.getCurrentValidators (all
//! validators, with each one's delegator count and weight) must all name the
//! same height H, and the block at H must not be a proposal block (the
//! snapshot describes committed state only). If a height is given, H must
//! equal it.
//!
//! The delegator lists need one call per validator (the API returns them only
//! for a single node ID), which takes minutes on mainnet while the tip moves.
//! They are read before the bracket and kept only if (a) no accepted block
//! after the read adds a delegator to that node or rewards one of its
//! delegators (blocks parsed with the library codec), and (b) the count and
//! the weight sum equal the bracket's numbers. Other nodes are read again and
//! the bracket repeats. On a quiet chain (Fuji) this is the old one-pass build.
//!
//! Permissionless stakers of other subnets are not read: the program finds
//! the elastic subnets (platform.getSubnets, platform.getSubnet; a
//! TransformSubnetTx is not allowed after Etna) and stops if one of them has
//! current stakers inside the bracket.
//! The text is then parsed and written again by the library, so the order,
//! the format and the checksum are the canonical ones.

use adn_pchain::{cb58, NodeId, PChain};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::process::{exit, Command};

fn call(url: &str, method: &str, params: Value) -> Value {
    // Public endpoints answer 429 when called too fast: back off and retry.
    for attempt in 0..8 {
        if let Some(v) = call_once(url, method, &params) {
            return v;
        }
        let wait = 2u64 << attempt.min(4);
        eprintln!("build_snapshot: {method}: failed, retry in {wait} s");
        std::thread::sleep(std::time::Duration::from_secs(wait));
    }
    die(&format!("{method}: failed 8 times"))
}

fn call_once(url: &str, method: &str, params: &Value) -> Option<Value> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let out = Command::new("curl")
        .args(["-sS", "--fail", "-m", "60", "-H", "content-type: application/json", "--data-binary", "@-", url])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.take().unwrap().write_all(body.as_bytes())?;
            c.wait_with_output()
        })
        .unwrap_or_else(|e| die(&format!("curl: {e}")));
    if !out.status.success() {
        return None;
    }
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| die(&format!("{method}: {e}")));
    match v.get("result") {
        Some(r) => Some(r.clone()),
        None => die(&format!("{method}: {v}")),
    }
}

fn die(m: &str) -> ! {
    eprintln!("build_snapshot: {m}");
    exit(1)
}

fn n(v: &Value, k: &str) -> u64 {
    v[k].as_str().and_then(|s| s.parse().ok()).unwrap_or_else(|| die(&format!("field {k} in {v}")))
}

/// "20.0000" (percent with 4 decimals) to shares of 1,000,000.
fn shares(s: &str) -> u64 {
    let (i, f) = s.split_once('.').unwrap_or((s, ""));
    let f = format!("{f:0<4}");
    if f.len() != 4 {
        die(&format!("delegation fee {s}"));
    }
    i.parse::<u64>().unwrap() * 10_000 + f.parse::<u64>().unwrap()
}

fn height(url: &str) -> u64 {
    n(&call(url, "platform.getHeight", json!({})), "height")
}

/// Delegator lines of one node, read with getHeight just before.
struct Dels {
    at: u64,
    count: u64,
    weight: u64,
    txs: Vec<[u8; 32]>,
    lines: Vec<String>,
}

fn pause() {
    std::thread::sleep(std::time::Duration::from_millis(250));
}

fn read_dels(url: &str, node: &str) -> Dels {
    let at = height(url);
    pause();
    let one = call(url, "platform.getCurrentValidators", json!({"nodeIDs": [node]}));
    pause();
    let ds = one["validators"][0]["delegators"].as_array().cloned().unwrap_or_default();
    let mut d = Dels { at, count: ds.len() as u64, weight: 0, txs: vec![], lines: vec![] };
    for x in &ds {
        d.weight += n(x, "weight");
        let tx = x["txID"].as_str().unwrap();
        d.txs.push(adn_pchain::cb58::decode(tx).and_then(|b| b.try_into().ok()).unwrap_or_else(|| die("delegator tx id")));
        d.lines.push(format!(
            "D {node} {tx} {} {} {} {} - - - -",
            n(x, "weight"),
            n(x, "startTime"),
            n(x, "endTime"),
            n(x, "potentialReward")
        ));
    }
    d
}

/// The elastic subnets (their permissionless stakers would need S lines).
fn elastic_subnets(url: &str) -> Vec<String> {
    let subs = call(url, "platform.getSubnets", json!({}));
    let (mut n_sub, mut out) = (0, vec![]);
    for s in subs["subnets"].as_array().unwrap_or_else(|| die("subnets")) {
        let id = s["id"].as_str().unwrap();
        n_sub += 1;
        let no_keys = s["controlKeys"].as_array().is_none_or(|a| a.is_empty());
        if id == "11111111111111111111111111111111LpoYY" || !no_keys || s["threshold"].as_str() != Some("0") {
            continue;
        }
        pause();
        let one = call(url, "platform.getSubnet", json!({"subnetID": id}));
        if one["subnetTransformationTxID"].as_str() != Some("11111111111111111111111111111111LpoYY") {
            out.push(id.to_string());
        }
    }
    eprintln!("build_snapshot: {n_sub} subnets, elastic: {out:?}");
    out
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 3 && a.len() != 4 {
        die("usage: build_snapshot <P-Chain API url> <fuji|mainnet> [height]");
    }
    let (url, net) = (&a[1], &a[2]);
    let pin: Option<u64> = a.get(3).map(|h| h.parse().unwrap_or_else(|_| die("height")));
    let elastic = elastic_subnets(url);
    let mut dels: std::collections::HashMap<String, Dels> = Default::default();
    // Blocks already parsed: height -> nodes whose delegators the block changes.
    let mut touched: std::collections::BTreeMap<u64, Vec<String>> = Default::default();
    let mut round = 0;
    loop {
        round += 1;
        if round > 30 {
            die("no consistent read in 30 rounds");
        }
        // The bracket.
        let h0 = height(url);
        if pin.is_some_and(|p| p != h0) {
            die(&format!("tip is {h0}, not the pinned height {}", pin.unwrap()));
        }
        let blk = call(url, "platform.getBlockByHeight", json!({"height": h0.to_string(), "encoding": "hex"}));
        let raw = hex(blk["block"].as_str().unwrap_or_else(|| die("block")));
        let type_id = u32::from_be_bytes(raw[2..6].try_into().unwrap());
        if !(adn_pchain::codec::BANFF_PROPOSAL..=adn_pchain::codec::BANFF_STANDARD).contains(&type_id) {
            die(&format!("tip block type {type_id}"));
        }
        let sup = call(url, "platform.getCurrentSupply", json!({}));
        let cur = call(url, "platform.getCurrentValidators", json!({}));
        // An elastic subnet with current stakers is not supported (no S lines).
        for id in &elastic {
            let v = call(url, "platform.getCurrentValidators", json!({"subnetID": id}));
            if v["validators"].as_array().is_none_or(|a| !a.is_empty()) {
                die(&format!("elastic subnet {id} has current stakers; S lines are not built"));
            }
        }
        let h1 = height(url);
        if type_id == adn_pchain::codec::BANFF_PROPOSAL || n(&sup, "height") != h0 || h1 != h0 {
            eprintln!("build_snapshot: round {round}: tip moved or proposal tip ({h0} -> {h1}), again");
            std::thread::sleep(std::time::Duration::from_secs(2));
            continue;
        }
        let time = u64::from_be_bytes(raw[6..14].try_into().unwrap());
        let id: [u8; 32] = Sha256::digest(&raw).into();
        let supply = n(&sup, "supply");
        let vals = cur["validators"].as_array().unwrap_or_else(|| die("validators")).clone();

        // Parse every block after the oldest delegator read, up to h0 or the
        // newest read (a load-balanced endpoint can answer from nodes at
        // different heights, so a read can name a height above h0).
        let lo = dels.values().map(|d| d.at).min().unwrap_or(h0).min(h0);
        let hi = dels.values().map(|d| d.at).max().unwrap_or(h0).max(h0);
        let mut owner: std::collections::HashMap<[u8; 32], String> = Default::default();
        for (node, d) in &dels {
            for t in &d.txs {
                owner.insert(*t, node.clone());
            }
        }
        for h in lo + 1..=hi {
            if touched.contains_key(&h) {
                continue;
            }
            pause();
            let r = call(url, "platform.getBlockByHeight", json!({"height": h.to_string(), "encoding": "hex"}));
            let b = adn_pchain::codec::parse_block(&hex(r["block"].as_str().unwrap()))
                .unwrap_or_else(|e| die(&format!("block {h}: {e}")));
            let mut t = vec![];
            for tx in b.txs.iter().chain(b.proposal.iter()) {
                match &tx.body {
                    adn_pchain::codec::TxBody::AddPermissionlessDelegator { node, .. } => t.push(node.to_string()),
                    adn_pchain::codec::TxBody::RewardValidator { tx } => {
                        if let Some(n) = owner.get(&tx.0) {
                            t.push(n.clone());
                        }
                    }
                    _ => {}
                }
            }
            touched.insert(h, t);
        }

        // Which nodes need a (new) delegator read.
        let mut redo = vec![];
        for v in &vals {
            let node = v["nodeID"].as_str().unwrap().to_string();
            let (count, weight) = (n(v, "delegatorCount"), n(v, "delegatorWeight"));
            let ok = match dels.get(&node) {
                None => count == 0,
                Some(d) => {
                    d.count == count
                        && d.weight == weight
                        && (d.at == h0
                            || !touched.range(d.at.min(h0) + 1..=d.at.max(h0)).any(|(_, ns)| ns.contains(&node)))
                }
            };
            if !ok {
                redo.push(node);
            }
        }
        if !redo.is_empty() {
            eprintln!("build_snapshot: round {round} at {h0}: reading delegators of {} nodes", redo.len());
            for node in redo {
                let d = read_dels(url, &node);
                dels.insert(node, d);
            }
            continue;
        }

        let mut lines = vec![];
        for v in &vals {
            let node = v["nodeID"].as_str().unwrap();
            let fee = shares(v["delegationFee"].as_str().unwrap());
            let common = format!(
                "{node} {} {} {} {} {}",
                v["txID"].as_str().unwrap(),
                n(v, "weight"),
                n(v, "startTime"),
                n(v, "endTime"),
                n(v, "potentialReward")
            );
            let delegatee = n(v, "accruedDelegateeReward");
            if v.get("autoCompoundRewardShares").is_some() {
                lines.push(format!(
                    "A {common} {fee} {delegatee} {} {}",
                    n(v, "autoCompoundRewardShares"),
                    n(v, "nextPeriod")
                ));
            } else {
                lines.push(format!("V {common} {fee} {delegatee} - -"));
            }
            if let Some(d) = dels.get(node) {
                if d.count > 0 {
                    lines.extend(d.lines.iter().cloned());
                }
            }
            node.parse::<NodeId>().unwrap_or_else(|e| die(&e.to_string()));
        }
        let mut text = format!(
            "pchain-snapshot 1\nnetwork {net}\nheight {h0}\nblock {}\ntime {time}\nsupply {supply}\nstakers {}\n\
             # kind node tx weight start end reward shares delegatee_reward compound_shares next_period\n",
            cb58::encode(&id),
            lines.len()
        );
        for l in &lines {
            text.push_str(l);
            text.push('\n');
        }
        text.push_str("history 0\n");
        let sum: String = Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        text.push_str(&format!("sha256 {sum}\n"));
        // Canonical form through the library (sorts, checks every staker).
        let dir = std::env::temp_dir().join("pchain-build-snapshot-none");
        let c = PChain::open(&dir, text.as_bytes()).unwrap_or_else(|e| die(&format!("snapshot does not load: {e}")));
        print!("{}", c.snapshot_text_no_history());
        eprintln!("build_snapshot: height {h0}, {} stakers, {round} rounds, {} blocks parsed", lines.len(), touched.len());
        return;
    }
}

fn hex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let b: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    let (body, check) = b.split_at(b.len() - 4);
    if Sha256::digest(body)[28..] != *check {
        die("hex checksum");
    }
    body.to_vec()
}
