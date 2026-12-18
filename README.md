# avalanche-defi-node

Rust Avalanche C-Chain state server for Linux. The native follower tracks P-Chain validators and C-Chain consensus. It executes SAE blocks locally, publishes finalized state through one Unix socket and can retain a weekly archive. Mainnet and Fuji only. The binary interface is in [src/wire.rs](src/wire.rs) and [src/server](src/server). The crate re-exports its component libraries.

## Start a mainnet node

Build with Rust 1.100.1 or later. Use a new or empty directory on a local SSD. The [Firewood fork](https://github.com/slippage-samurai/firewood/commit/10cca6e167fba63a7a3260d8b9647d9f01a655bf) uses format 9000. Never open shared or hard-linked files.

```sh
cargo build --release --locked --bin defi-node
target/release/defi-node --db state --allow-mainnet --archive
```

An empty mainnet directory fetches the [public R2 catalog](https://pub-afa167e956d842b1906fe3338b43f643.r2.dev/mainnet/firewood9000/catalog.json) automatically. Omit `--archive` to download only the newest restartable checkpoint. An archive takes the newest checkpoint covered by the published weeks and executes the remaining archived blocks locally before fetching missing blocks from peers. The first state is October 3, 2026 at height 96,644,300. Each history file covers a continuous range of finalized blocks. The initial file starts at 96,644,301. Checkpoints include Firewood, bytecode, gas and settlement data and P-Chain validator history.

The client checks file sizes and SHA-256 digests, verifies the restored state against its checkpoint and checks the history anchor before installing the database. Allow room for a checkpoint (initially about 66 GB), the signed-block cache during catch-up, the requested history and one temporary week file. A local checkpoint always takes precedence on restart. Clients can connect to `state/state.sock` during catch-up. Supply a trusted manifest explicitly for Fuji.

## Checkpoints and restarts

A fresh checkpoint contains `checkpoint.json`, `code.bin` and `firewood/firewood.db`. Verify the publisher's hashes before opening. The checkpoint at 103134336 needs 66.42 GB plus growth and follower space. The follower needs accepted blocks starting 256 heights before the checkpoint and a descendant that settles its exact root. On an interrupted catch-up the follower rechecks saved signed blocks against a fresh peer poll and downloads missing ranges. Allow temporary space for these blocks in `follower/backfill.tmp`. The file is removed after a successful round. An existing directory is reused on restart. Use `--serve-only` for local reads with networking disabled. `--net mainnet` or `--net fuji` optionally checks the checkpoint network. Mainnet networking requires `--allow-mainnet`.

Use `--archive` on every run of an archive. A release with no existing weeks starts recording at the first checkpoint successor. Omit `--from` in that case. Validator history must cover the parent P height of the first archived block. The follower uses the compact P history in a restored release automatically. For a bare seed you can supply `--p-snapshot FILE` and repeat that option through the first successful bootstrap. The built-in mainnet P seed is too recent for October 3. Missing historical weights stop ingestion.

A stopped release can supply current state or an existing continuous archive. Set `ADN_MANIFEST` or pass `--manifest` with a trusted local manifest path or URL on initial restore. Use a fresh destination. For example, with an archive release available locally:

```sh
target/release/defi-node --db restored --manifest release/manifest.json --archive --from 2026-12-01 --allow-mainnet
```

Omit `--from` for all available weeks. A date includes the covering week through the release head. Omit both archive flags for current state only. Existing databases resume locally. Download selection applies to first restore only.

Send SIGINT or SIGTERM and wait for exit. To prepare a local release from a stopped node with a saved P tip, run `target/release/defi-node snapshot --db state --out release`. Keep the manifest and its files together. The command does no uploading. The old R2 manifest below is for the offline converter only.

On a publisher without space for a second copy, add `--index-only`. This opens and closes the stopped database in place. The output contains the manifest and week predecessor contexts. Upload the contexts from that output directory and only the listed data files from the stopped database. Keep the node stopped until those files have been copied and verified. Publish the manifest last. Never publish the whole node directory.

## Produce snapshots on a dedicated archive

Use `--archive --pause-node-and-copy-snapshots-to /path/to/outbound` on a dedicated publisher. Keep this directory separate from the database. Each three-day interval starts at the original archive predecessor's block time. At the first finalized block reaching each cutoff the node closes the follower, socket, RPC and Firewood. It copies a restartable `firewood-HEIGHT/` with a standalone manifest, then reopens and continues. A pending checkpoint delays the next copy until the consumer removes it.

The first finalized block of the next Monday UTC week seals the preceding range. Its `history-FIRST-LAST/` contains `week.json` and one `history/FIRST-LAST.bin` with the predecessor context followed by the compacted database files in descriptor order. File lengths and digests are in the descriptor. Both schedules run during catch-up. Shutdown alone creates no snapshot.

A separate consumer can take completed directories. Ignore dotfiles and preserve `.staged.json` across restarts. Upload each checkpoint under its numeric height and each history object at its listed path. Publish a version 2 catalog containing `snapshots` (standalone state manifests ordered by height) and `weeks` (continuous descriptors ordered by height) after verifying the objects. Preserve at least one checkpoint covered by the published weeks. Remove a staging directory only after confirming publication. The node needs no cloud credentials.

## Socket

Mount the socket directory into clients. Give access only to trusted clients. Every client may submit signed transactions. All connections receive new events, including catch-up, without a subscription or replay. Rebuild caches on disconnect. A blocked reader can be dropped. Clients decide when a tip is fresh enough to act on.

All integers are unsigned little endian unless specified. Each frame starts with a u32 length excluding itself, u8 kind, u64 request ID and body. Use unique nonzero IDs and handle responses out of order. ID zero is reserved for broadcasts. A blob has a u32 length followed by bytes. Addresses are 20 bytes. Hashes, balances, slots and values are 32 bytes in canonical order. An account contains nonce u64, balance, code hash and a one-byte multicoin flag.

| Kind | Request body | Result body |
|---|---|---|
| 1 status | empty | latest, oldest state, oldest scan height (each u64), block hash, executed root, archive flag u8 |
| 2 read | height u64, count u32, tagged keys | resolved height, count and results in request order |
| 3 scan | height u64, tag u8, optional owner hash prefix | zero or more row frames, then resolved height |
| 4 send | count u32 and signed transaction blobs | tip height, last transaction hash, count u32, pairs of 20-byte proposer ID and write time u64 in Unix ns |

Read and scan resolve the maximum u64 to latest once. Tag 1 plus address returns a presence byte and an account if present. Tag 2 plus address and normalized C-Chain slot returns its value. Tag 3 plus code hash returns a presence byte and a runtime code blob if present. Tag 4 plus address returns the storage root at a recent Firewood height. Code is content-addressed. A batch pins one finalized view.

Scans use recent views only. Tags 1 and 2 take 0 to 32 bytes of the Keccak address hash as a prefix. Each row is owner hash plus account, or owner hash plus hashed slot and value. Tag 3 takes no prefix and returns code hash plus code blob. A row frame starts with the resolved height followed by packed rows. Discard partial results on error.

Responses are 0x40 result, 0x41 rows, 0x42 error with message blob, 0x43 not ready or 0x44 out of range. Requests are limited to 4 MiB, batches to 65,536 reads and read responses to 32 MiB. Send uses one ordered PushGossip to the next proposer, with no retries or fallback. A successful write guarantees neither inclusion nor execution order.

Events share a prefix of height, inner block hash, inner parent hash, proposer wrapper ID, parent wrapper ID, time in Unix ms and a backfill byte. See `Frame::block`, `Frame::overlay` and `Frame::forecast` for exact encoding.

| Kind | Payload after prefix |
|---|---|
| 0x80 seen, 0x81 verified, 0x82 invalid, 0x84 preferred | empty |
| 0x83 executed | counted original addresses, account changes, wipes, normalized slots and new values, then distinct runtime code by hash |
| 0x85 finalized | executed state root |
| 0x86 schedule | P height, count u32 and the next 30 seconds of earliest slots with height, Unix ms, slot u64 and 20-byte proposer ID |

Only finalized heights can be queried. Apply contiguous speculative overlays locally. Preference, acceptance and later SAE settlement are separate. An overlay alone conveys no consensus decision.

## HTTP JSON-RPC

HTTP is off by default. Add `--rpc 127.0.0.1:9650` for a trusted local endpoint. HTTP and socket clients can use the same process. Outside clients need their own access control. POST a JSON-RPC 2.0 request or batch to `/` or `/ext/bc/C/rpc`. Use positional parameters and Content-Length. The server accepts request bodies up to 2 MiB and closes the connection after the response.

| Data | Methods |
|---|---|
| Node and state | `web3_clientVersion`, `net_version`, `eth_chainId`, `eth_blockNumber`, `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` |
| Connected sender | `eth_sendRawTransaction` makes one attempt to the next proposer |
| Archived blocks | `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getBlockTransactionCountByNumber`, `eth_getBlockTransactionCountByHash` |
| Archived transactions | `eth_getTransactionByHash`, `eth_getTransactionByBlockNumberAndIndex`, `eth_getTransactionByBlockHashAndIndex`, `eth_getTransactionReceipt`, `eth_getBlockReceipts`, `eth_getLogs` |
| Archived execution | `eth_call`, `eth_estimateGas`, `debug_traceCall`, `debug_traceTransaction`, `debug_traceBlockByNumber`, `debug_traceBlockByHash` |

Latest, safe and finalized refer to the local finalized height. An archive RPC tip advances once that block is readable in the archive. During catch-up it can be behind the network. Pending state is unavailable. With `--archive`, `adn_getArchiveRange` returns `firstState`, `firstBlock` and `latest` in hex. The predecessor state is available for replay. A missing block or transaction returns null, and an unavailable state or incomplete log range returns an error.

The canonical header can settle earlier executions. Use `executionBaseFeePerGas`, `executionGasUsed` (including atomic operations) and `executionStateRoot` for the block's own execution. `adn_getProposerContext` takes a block number or tag and returns its signed wrapper, proposer and slot, parent timing, P heights and validator weights. Node IDs are hex bytes.

A sequential indexer can read `adn_getArchiveRange`, then request each block with receipts and traces. Use `callTracer` for full blocks. For example, after exporting `HEIGHT` as a retained hex height, run

```sh
curl -sS http://127.0.0.1:9650/ext/bc/C/rpc -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"debug_traceBlockByNumber","params":["'"$HEIGHT"'",{"tracer":"callTracer"}]}'
```

Traces are computed on demand from parent state. Replay checks gas and receipts before returning results. Transaction tracing replays the containing block. The server also supports `prestateTracer`, `noopTracer` and step logging up to 250,000 gas per call or block. Step logging excludes memory and return-data snapshots. A transaction trace uses the budget of the whole block. Request smaller ranges if a log query exceeds the result limit. Historical proofs and client-supplied tracers are unsupported.

## Storage

The writer publishes the view and notifies clients before syncing history, new code and restart metadata, then commits Firewood. The fork retains 4,097 revisions and wakes its persistence worker at about 2,048 state changes. A repeated root may not advance that counter. Pruned nodes retain no on-disk diffs. Keep the complete state directory across restarts.

Archive mode adds an LZ4-compressed Fjall database per Monday UTC week of block time. A finalized block, previous state values, proposer metadata, receipts and lookup indexes are atomic within one week. Historical reads find the first change strictly after the requested height. Shutdown leaves the open week resumable. The archive contains replay inputs, with no stored traces or historical tries.

## Convert an older R2 base

The [public manifest](https://pub-afa167e956d842b1906fe3338b43f643.r2.dev/MANIFEST.txt) lists object keys, lengths and SHA-256 digests. These older flat bases and v2 sections can seed current state. Their inner blocks lack the signed proposer wrappers required by the new archive. To create a compact checkpoint locally, take the newest completed base with a published successor section. The converter needs the frozen input and output on disk at once. Budget about 135 GB plus build space and room for growth. Use a new destination. Never convert a base being folded by a running node.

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
