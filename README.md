# avalanche-defi-node

Rust Avalanche C-Chain node as a library. One process: P2P (non-validator), P-Chain and C-Chain Snowman follow, block execution (revm, bit-exact with avalanchego v1.15.3 / subnet-evm), state store with daily bases and an archive log. No RPC server; HTTP has `/metrics`, `/health` and `/v0/{pheight,validators,heads}`.

## Crates

Package `avalanche-defi-node` re-exports every member under its short name and builds the binary `defi-node`.

| module | package | what |
|---|---|---|
| `avanet` | adn-avanet | P2P transport (TLS, handshake, messages) |
| `pchain` | adn-pchain | P-Chain state: validator sets, proposer windows; built-in validator snapshots |
| `snowman` | adn-snowman | Snowman consensus (port of avalanchego) |
| `scheduler` | adn-scheduler | pure model of the next build time: when and to whom to pull blocks and push txs |
| `block` | adn-block | container and block decode, sender recovery |
| `exec` | adn-exec | subnet-evm execution on revm |
| `sae` | adn-sae | C-Chain rules: headers, gas clock, atomic txs, settlement |
| `store` | adn-store | state store: mmap base, write log, folds, trie roots, archive sections |
| `node` | adn-node | block loops (`layers::run_layers`), state reads, db open |
| `buddy` | adn-buddy | client of the Go buddy protocol (alternative block feed) |
| `follower` | adn-follower | native follower: network, P/C engines, pacer (block puller, tx pusher), HTTP |

```toml
avalanche-defi-node = { git = "https://github.com/containerman17/avalanche-defi-node" }
```

## Build, run

```sh
cargo build --release   # target/release/defi-node
target/release/defi-node node --native --net mainnet --allow-mainnet --snap NONE --db DB [--keep-days-history N --section-every 60000 --archive-dir DIR] [--fold-daily]
```

Flags: header of `src/bin/defi-node.rs`. `--snap` is read only when DB has no MANIFEST. History (old values, block bytes) is kept for `--keep-days-history` days (default all, 0 = none). Follower state goes to `DB-follower` (`--native-dir`). Exit 2 + `DB/HALT` on a wrong state root; no start while HALT exists. Linux x86-64 only (mmap, epoll, `TCP_INFO`). RAM: runs on 4 GB with the base mostly on disk; more page cache = faster.

## Snapshots

Public bucket: `https://pub-afa167e956d842b1906fe3338b43f643.r2.dev` (r2.dev: rate limited; no listing, read `MANIFEST.txt`).

- `MANIFEST.txt`: every object, `key size sha256 date what`.
- `mainnet/base-<H>/`: a db at block H. `MANIFEST` (12 B), `base-<H 20 digits>.bin` (about 66 GB), `top-<H>.bin`, `basetime-<H>`, `node-gas.txt` (gas of the 1024 blocks up to H: the gas clock seed needs it), `SHA256SUMS`, `DONE` (written last; no DONE = incomplete). Newest 3 kept, one new per day. First: base-102803520.
- `mainnet/history/sections/`: sealed archive log sections `log-<first block>.{wal,idx}` + `SHA256SUMS`. Only for `--archive-dir` history reads; not needed to bootstrap.

Bootstrap:

```sh
U=https://pub-afa167e956d842b1906fe3338b43f643.r2.dev
H=$(curl -s $U/MANIFEST.txt | grep -oP '^mainnet/base-\K[0-9]+(?=/DONE )' | sort -n | tail -1)
mkdir DB && cd DB
# r2.dev drops long transfers (seen: after 24 GB): resume until complete
for f in $(curl -s $U/mainnet/base-$H/SHA256SUMS | awk '{print $2}'); do until curl -fsSC - -o $f $U/mainnet/base-$H/$f; do sleep 5; done; done
curl -s $U/mainnet/base-$H/SHA256SUMS | sha256sum -c -
cd .. && target/release/defi-node node --native --net mainnet --allow-mainnet --snap NONE --db DB
```

The node fetches the blocks after H over P2P and executes them. Measured (2026-12-11, 12 cores, 22 GB RAM): download about 40 MB/s with 3 drops for the 66 GB base, open 10 s, gas clock seed 4.5 min, 25k blocks backfilled in 16 s and executed in a few minutes, then healthy at the head. Snapshots are made by `scripts/upload-snapshots.sh` on a running archive node (timer, every 10 min).

## Library use

- Blocks + state changes: `node::layers::run_layers(&RwLock<Store>, &mut feed, &LCfg, ..., Some(&mut hook))`; the hook (`node::run::Check`) gets every executed block (`CBlock`) with `Touched` (accounts, slots, pre-values, `BlockWrites`; per-tx change sets with `LCfg::record_txs`) and the `Tip`.
- Feed: `follower::start_with(Opts, allow_mainnet)` returns `(FollowerFeed, TxOut, Arc<Shared>)`. Any `node::layers::Feed` works (e.g. `BuddyFeed`).
- State reads at a head: `node::base::{Reads, StoreBase}` over `store::Store` (account, slot, code); hold the store read lock.
- Proposer schedule and peers: `Shared::{targets, heights}` (slot-0 proposers of the next heights), `Shared::net` (`follower::wire::Wire`: `app_gossip`, `rtt`, `is_up`, `stats`), `Shared::metrics`.
- Tx out: `TxOut::send_tx` (to the next proposers now), `send_txs` (one gossip, k heights), `send_txs_all` (also every up validator), `send_txs_rule` (send_txs, or send_txs_all under `FAULT_SHARE` = 95% connected stake), `send_tx_lead` (pusher: arrive `lead_ns` before the predicted build).
- Scheduler: `Opts::sched` takes any `follower::sched::Scheduler`; default `scheduler::Scheduler`.
- Mempool: none here. Feed your own source; send with `TxOut`.
- Example: `examples` are not in the repo; minimal user is 30 lines: open db (`node::db::open_db`), `follower::start_with`, `run_layers` with a hook that prints `b.header.number` and `t.slots.len()`.

## Trust model

Verified: every block is executed here and its state root must equal the header's (mismatch: HALT); block signatures and proposer windows (proposervm rules); P-Chain blocks are verified by proposervm rules and validator changes applied, but platformvm tx signatures, fees and UTXOs are not checked. Acceptance follows Snowman polls of stake-sampled validators, as a stock non-validator does: honest stake majority is assumed. Bootstrap from a peer frontier needs more than half of the beacon weight to agree.
Not verified: a snapshot base. Opening reads the root from `top-*.bin` and does not rehash the 66 GB base; a corrupt leaf shows only when a block writes near it (root mismatch, HALT). `SHA256SUMS` proves transport, not origin: you trust the publisher of the bucket.

## License

`LICENSE.md`: Avalanche C-Chain mainnet and Fuji only; any other use needs written permission.
