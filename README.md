# avalanche-defi-node

Rust Avalanche C-Chain node as a library. One process: P2P (non-validator), P-Chain and C-Chain Snowman follow, block execution (revm, bit-exact with avalanchego v1.15.3 / subnet-evm), Firewood 9000 current state and a separate archive log. No RPC server; HTTP has `/metrics`, `/health` and `/v0/{pheight,validators,heads}`.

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
| `store` | adn-store | Firewood or flat state, roots, recovery log and archive sections |
| `node` | adn-node | block loops (`layers::run_layers`), state reads, db open |
| `buddy` | adn-buddy | client of the Go buddy protocol (alternative block feed) |
| `follower` | adn-follower | native follower: network, P/C engines, pacer (block puller, tx pusher), HTTP |

```toml
avalanche-defi-node = { git = "https://github.com/containerman17/avalanche-defi-node" }
```

## Firewood 9000

Linux x86-64, tested with Rust 1.100.1. Both Firewood crates use [the 9000 fork at 10cca6e](https://github.com/slippage-samurai/firewood/commit/10cca6e167fba63a7a3260d8b9647d9f01a655bf). Its on-disk format is incompatible with stock Firewood. Ethereum hashing and pruning are enabled.

Use one writable, private directory per process. A fresh seed contains `state/checkpoint.json`, `state/code.bin` and `state/firewood/firewood.db`. Verify the publisher's checksums before first open. The mainnet seed at 103134336 needs 66.42 GB plus space for growth, follower data and history. Never open the publisher's copy or hard-link its files.

```sh
cargo build --release --locked --bin defi-node
mkdir -p history
target/release/defi-node node --native --net mainnet --allow-mainnet --db state --archive-dir history
```

The node detects Firewood from the directory. The block source must cover the seed window starting 256 blocks before the checkpoint, its accepted successors and the chain to the head. A fresh start checks the block hash and waits for an accepted descendant that settles the checkpoint's exact execution height and root. The mainnet seed above is confirmed by 103134343. A skipped or mismatched checkpoint fails startup.

Contract code stays outside the trie. Each record in immutable `code.bin` and append-only `code.delta` is a Keccak-256 hash, a big-endian u32 length and the code. Opening checks the hashes and indexes file offsets. Preserve the entire working directory after startup, including `node-gas.txt`, `code.delta`, `firewood.anchor` and the recovery logs. The initial three files alone cease to be a snapshot once the trie advances.

The live store uses AvalancheGo v1.15.5 C-Chain settings for [disk lag](https://github.com/ava-labs/avalanchego/blob/fbe5a2f6bbe003e0433b745af6e9152dbc878597/vms/evm/saedb/tracker.go#L32-L38) and [read caching](https://github.com/ava-labs/avalanchego/blob/fbe5a2f6bbe003e0433b745af6e9152dbc878597/vms/evm/firewood/triedb.go#L136-L155). It caches all reads within a 512 MiB budget and keeps 4,097 revisions. Each accepted block gets a proposal. Firewood [wakes its writer](https://github.com/slippage-samurai/firewood/blob/10cca6e167fba63a7a3260d8b9647d9f01a655bf/firewood/src/persist_worker.rs#L100-L107) after 2,048 changes of root and limits disk lag to 4,096. Unchanged roots do not advance that count. A clean close flushes pending revisions. The offline converter limits memory separately because each batch contains many accounts and slots.

The store syncs new code and the block log before committing a proposal. A sealed section stays in the working directory until its end is both settled and covered by the persistence guarantee. Recovery finds the reopened root in the ordered log and checks each missing proposal against its logged root before committing it. Send SIGTERM for a clean close, or call `Store::close` when embedding. Process recovery has been exercised. Machine power loss is outside this guarantee.

## Bootstrap Firewood from R2

The [public manifest](https://pub-afa167e956d842b1906fe3338b43f643.r2.dev/MANIFEST.txt) lists object keys, lengths and SHA-256 digests. The archive node publishes flat bases daily and v2 history sections as they seal. To create a compact checkpoint locally, take the newest completed base with a published successor section. The converter needs the frozen input and output on disk at once. Budget about 135 GB plus build space and room for growth. Use a new destination. Never convert a base being folded by a running node.

Run in Bash at the repository root. Rerun the download if r2.dev drops a long transfer. The commands resume partial files.

```bash
set -eu
U=https://pub-afa167e956d842b1906fe3338b43f643.r2.dev
mkdir -p frozen
curl -fsS --retry 5 "$U/MANIFEST.txt" -o frozen/manifest
H=$(awk '
  /^mainnet\/history\/sections\/log-[0-9]+\.wal / { split($1,a,/[.-]/); logs[a[2]+0]=1 }
  /^mainnet\/base-[0-9]+\/DONE / { split($1,a,/[\/-]/); bases[a[3]+0]=1 }
  END { for (h in bases) if ((h+1) in logs && h+0 > best) best=h+0; print best }
' frozen/manifest)
test -n "$H"
B=$(printf 'base-%020d.bin' "$H")
W=$(printf 'log-%020d.wal' "$((H+1))")
for key in "mainnet/base-$H/$B" "mainnet/history/sections/$W"; do
  file=frozen/${key##*/}
  read -r size hash < <(awk -v k="$key" '$1==k {print $2,$3}' frozen/manifest)
  if [[ ! -f $file || $(stat -c %s "$file") -lt $size ]]; then
    curl -fS --retry 8 --retry-all-errors -C - -o "$file" "$U/$key"
  fi
  printf '%s  %s\n' "$hash" "$file" | sha256sum -c -
done
cargo build --release --locked --features dense-snapshots --bin convert-firewood
target/release/convert-firewood "frozen/$B" "frozen/$W" state
```

The converter recomputes the base root. If settlement jumps over H, it applies the section's first writes up to the first exactly settled height. It checks each resulting root, closes, reopens and publishes `checkpoint.json` last. An unfinished output directory cannot be used as a seed. Build and run `defi-node` as above with default features. `dense-snapshots` is for the offline writer.

## History and existing flat databases

Both backends keep the same recovery records and optional v2 history with undo data, raw blocks and side indexes. `--keep-days-history N` defaults to 99999 days of block time, 0 disables new history. `--section-every` defaults to 60000 blocks, rounded up to an epoch end. An existing `--archive-dir` receives sealed sections once restart no longer needs them. Use the same archive path on subsequent runs. Firewood retains recent roots for delayed settlement checks and skips flat folds. The page-based `--prefetch` requires a flat database.

An existing flat `MANIFEST` still works. The following Bash commands restore the newest completed flat base directly from R2, including `node-gas.txt` for the gas clock. Start in an empty `flat` directory on first use. Resume an interrupted download with the same H.

```sh
set -eu
U=https://pub-afa167e956d842b1906fe3338b43f643.r2.dev
H=$(curl -fsS "$U/MANIFEST.txt" | grep -oP '^mainnet/base-\K[0-9]+(?=/DONE )' | sort -n | tail -1)
test -n "$H"
mkdir -p flat
(
  cd flat
  curl -fsS "$U/mainnet/base-$H/SHA256SUMS" -o SHA256SUMS
  while read -r hash f; do
    if ! printf '%s  %s\n' "$hash" "$f" | sha256sum --quiet -c - 2>/dev/null; then
      curl -fS --retry 8 --retry-all-errors -C - -o "$f" "$U/mainnet/base-$H/$f"
    fi
  done < SHA256SUMS
  sha256sum -c SHA256SUMS
)
target/release/defi-node node --native --net mainnet --allow-mainnet --snap NONE --db flat
```

An empty database can also import a legacy snapshot using `--snap FILE`. The archive publisher can keep using `--fold-daily` and `scripts/upload-snapshots.sh`. Keep the flat files separate from the Firewood directory.

Follower data defaults to `DB-follower` (`--native-dir`). A wrong state root writes `DB/HALT` and exits 2. A later start refuses to run while that file exists. See the header in `src/bin/defi-node.rs` for other flags.

## Library use

- Blocks + state changes: `node::layers::run_layers(&RwLock<Store>, &mut feed, &LCfg, ..., Some(&mut hook))`; the hook (`node::run::Check`) gets every executed block (`CBlock`) with `Touched` (accounts, slots, pre-values, `BlockWrites`; per-tx change sets with `LCfg::record_txs`) and the `Tip`.
- Feed: `follower::start_with(Opts, allow_mainnet)` returns `(FollowerFeed, TxOut, Arc<Shared>)`. Any `node::layers::Feed` works (e.g. `BuddyFeed`).
- State reads at a head: `node::base::{Reads, StoreBase}` over `store::Store` (account, slot, code); hold the store read lock.
- Open either backend with `node::db::open_db`. Use `Store::at(None)` for final state or `Store::at(Some(&spec))` for a layer. Use `flat_base()` to check for an mmap base before calling flat-only methods such as `reader()`, `base()` or `base_arc()`.
- For a boot scan under the read guard, `Store::for_each_slot(&prefix, |owner, slot, value| ...)` visits final nonzero slots. Partition by bytes of the hashed owner, pass an empty slice for all accounts or a 32-byte hash for one contract. `for_each_code_hash` visits known code hashes. Order is unspecified. Wait for a running flat fold to finish before either scan.
- For historical reads, keep the read guard and call `store::archive::Archive::at(&store)`, then `get(&key, height)` or `block_raw(height)`. `block(height)` returns the write set and undo data for `archive::walk_olds`. Supply contiguous history covering the requested range.
- Proposer schedule and peers: `Shared::{targets, heights}` (slot-0 proposers of the next heights), `Shared::net` (`follower::wire::Wire`: `app_gossip`, `rtt`, `is_up`, `stats`), `Shared::metrics`.
- Tx out: `TxOut::send_tx` (to the next proposers now), `send_txs` (one gossip, k heights), `send_txs_all` (also every up validator), `send_txs_rule` (send_txs, or send_txs_all under `FAULT_SHARE` = 95% connected stake), `send_tx_lead` (pusher: arrive `lead_ns` before the predicted build).
- Scheduler: `Opts::sched` takes any `follower::sched::Scheduler`; default `scheduler::Scheduler`.
- Mempool: none here. Feed your own source; send with `TxOut`.
- Example: `examples` are not in the repo; minimal user is 30 lines: open db (`node::db::open_db`), `follower::start_with`, `run_layers` with a hook that prints `b.header.number` and `t.slots.len()`.

## Trust model

The node executes each block and checks the roots carried by C-Chain headers against the post-state at each header's settled height. A header can cover an earlier block, and consecutive headers can skip execution heights. Snowman polls assume an honest stake majority. A peer frontier needs agreement from more than half the beacon weight. Proposer signatures and windows are verified. The node applies P-Chain validator changes without validating platformvm transaction signatures, fees or UTXOs.

Trust the snapshot publisher. Checksums protect transfer integrity. A fresh Firewood seed is checked against a settled root, but opening a trie does not rehash every stored leaf. A flat reopen reads the root from `top-*.bin`. Offline conversion rebuilds the trie from the flat records.

## License

`LICENSE.md`: Avalanche C-Chain mainnet and Fuji only; any other use needs written permission.
