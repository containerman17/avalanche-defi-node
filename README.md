# avalanche-defi-node

Rust Avalanche C-Chain state server for Linux. The native follower tracks P-Chain validators and C-Chain consensus. It executes SAE blocks locally, serves bots and block builders over one Unix socket and can retain a weekly archive. Mainnet and Fuji only. The binary interface is in [src/wire.rs](src/wire.rs) and [src/server](src/server). The crate re-exports its component libraries.

## Start a mainnet node

Each commit on `main` [builds a Linux amd64 image](https://github.com/containerman17/avalanche-defi-node/actions/workflows/container.yml). Use the full Git commit SHA as the image tag to pin a build. The `latest` tag follows the head of `main` after the startup check passes. Pull the new image and recreate the container to upgrade a running node.

```sh
docker run --name defi-node --volume defi-state:/state \
  ghcr.io/containerman17/avalanche-defi-node:latest
```

The image runs as UID and GID 65532 and defaults to `--db /state/db --allow-mainnet`. Keep the volume on restart. For a bind mount, make the parent writable by that user. To share the socket, mount a separate directory at `/ipc` and supply the full argument list `--db /state/db --allow-mainnet --socket /ipc/state.sock`.

Build locally with `docker build -t defi-node .` or compile the binary with Rust 1.100.1 or later. Use a new or empty directory on a local SSD. The [Firewood fork](https://github.com/slippage-samurai/firewood/commit/57fad899ad361d070396762880cb456ff205d31c) uses the `firewood-9000-v2` format. Start with a fresh v2 release when upgrading from v1. Keep old databases separate. Never open shared or hard-linked files.

```sh
cargo build --release --locked --bin defi-node
```

### Pruned node

```sh
target/release/defi-node --db state --allow-mainnet
```

**Temporary pruned default.** An empty mainnet directory automatically downloads the [December 19 checkpoint at height 103,522,238](https://pub-afa167e956d842b1906fe3338b43f643.r2.dev/mainnet/firewood9000/v2/temporary-until-2026-12-20/manifest.json). It is outside the rolling catalog while the publisher catches up. The December 20 date in the path is a label. This build still uses that URL. Each worker needs its own writable directory and about 66 GB plus room for catch-up and growth. Restarts reuse the existing database.

In a container, mount a writable parent directory at `/state` and pass `--db /state/db`. First restore creates a sibling staging directory and renames it into place. A mount directly at the database path prevents that rename.

For an older build with Firewood 9000 v2 support, pass the linked URL with `--manifest` on first start. For a manual copy, fetch only the seven entries in the manifest's top-level `files` array relative to the manifest URL. Preserve the directory structure and verify each byte count and SHA-256 before starting. Use `manifest.state.height` for the saved tip. The seed in `checkpoint.json` can be older.

Keep `code.bin` (base EVM contract bytecode) and `code.delta` (later additions) together with Firewood. A pruned node skips `weeks`, `archive/` and `contexts/`. The rolling catalog's `history/FIRST-LAST.bin` files are sealed weekly archive bundles. They are unrelated to contract bytecode.

### Archive node

```sh
target/release/defi-node --db archive-state --allow-mainnet --archive
```

Fresh archives use the [public R2 catalog](https://pub-afa167e956d842b1906fe3338b43f643.r2.dev/mainnet/firewood9000/v2/catalog.json). History starts after the October 3, 2026 checkpoint at height 96,644,300. An archive restore picks the newest checkpoint covered by continuous sealed history and replays the suffix. To bootstrap a shorter archive starting after height 102,803,521, pass the temporary manifest explicitly with `--archive`. That standalone release includes the week in progress as individual files. Both modes follow peers after restore.

### Storage and verification

Use `--firewood-dir /fast/trie` to keep just `firewood.db` on another disk. Supply the same flag on every start and on `snapshot`. Use separate empty directories for the initial restore. To relocate a stopped v2 node, move the entire `state/firewood` directory to that path. The node leaves code, recovery data, history and the follower cache under `--db`. Exports always use the portable path `firewood/firewood.db`.

Use a matching Firewood release in an empty directory. The client checks file sizes and SHA-256 digests, verifies the restored state against its checkpoint and checks the history anchor before installing the database. Allow room for a checkpoint (initially about 66 GB), the signed-block cache during catch-up, the requested history and one temporary week file. A local checkpoint always takes precedence on restart. Clients can connect to `state/state.sock` during catch-up. Supply a trusted manifest explicitly for Fuji.

## Checkpoints and restarts

A published checkpoint includes `checkpoint.json`, `firewood/firewood.db`, `firewood.heads`, `code.bin`, `code.delta`, `follower/p-tip.txt` and its matching `follower/pchain/snapshot-HEIGHT.txt`. Keep the files from one release together. The follower needs accepted blocks starting 256 heights before the checkpoint and a descendant that settles its exact root. On an interrupted catch-up the follower rechecks saved signed blocks against a fresh peer poll and downloads missing ranges. Allow temporary space for these blocks in `follower/backfill.tmp`. The file is removed after a successful round. An existing directory is reused on restart. Use `--serve-only` for local reads with networking disabled. `--net mainnet` or `--net fuji` optionally checks the checkpoint network. Mainnet networking requires `--allow-mainnet`.

Use `--archive` on every run of an archive. A release with no existing weeks starts recording at the first checkpoint successor. Omit `--from` in that case. Validator history must cover the parent P height of the first archived block. The follower uses the compact P history in a restored release automatically. For a bare seed you can supply `--p-snapshot FILE` and repeat that option through the first successful bootstrap. The built-in mainnet P seed is too recent for October 3. Missing historical weights stop ingestion.

A stopped release can supply current state or an existing continuous archive. Set `ADN_MANIFEST` or pass `--manifest` with a trusted local manifest path or URL on initial restore. Use a fresh destination. For example, with an archive release available locally:

```sh
target/release/defi-node --db restored --manifest release/manifest.json --archive --from 2026-12-01 --allow-mainnet
```

Omit `--from` for all available weeks. A date includes the covering week through the release head. Omit both archive flags for current state only. Existing databases resume locally. Download selection applies to first restore only.

Send SIGINT or SIGTERM and wait for exit. To prepare a local release from a stopped node with a saved P tip, run `target/release/defi-node snapshot --db state --out release`. Keep the manifest and its files together. The command does no uploading.

On a publisher without space for a second copy, add `--index-only`. This opens and closes the stopped database in place. The output contains the manifest and week predecessor contexts. Upload the contexts from that output directory and only the listed data files from the stopped database. With `--firewood-dir`, take `firewood.db` from that directory and use the manifest path as the upload key. Keep the node stopped until those files have been copied and verified. Publish the manifest last. Never publish the whole node directory.

## Produce snapshots on a dedicated archive

Use `--archive --pause-node-and-copy-snapshots-to /path/to/outbound` on a dedicated publisher. Keep this directory separate from the database. Each three-day interval starts at the original archive predecessor's block time. At the first finalized block reaching each cutoff the node closes the follower, socket, RPC and Firewood. It copies a restartable `firewood-HEIGHT/` with a standalone manifest, then reopens and continues. A pending checkpoint delays the next copy until the consumer removes it.

The first finalized block of the next Monday UTC week seals the preceding range. Its `history-FIRST-LAST/` contains `week.json` and one `history/FIRST-LAST.bin` with the predecessor context followed by the compacted database files in descriptor order. File lengths and digests are in the descriptor. Both schedules run during catch-up. Shutdown alone creates no snapshot.

A separate consumer can take completed directories. Ignore dotfiles and preserve `.staged.json` across restarts. Upload each checkpoint under its numeric height and each history object at its listed path. Publish a version 2 catalog containing `snapshots` (standalone state manifests ordered by height) and `weeks` (continuous descriptors ordered by height) after verifying the objects. Preserve at least one checkpoint covered by the published weeks. Remove a staging directory only after confirming publication. The node needs no cloud credentials.

## Socket

Use `--socket /shared/state.sock` for trusted local clients. Mount the parent directory into each container. The socket is mode `0660`. Each connection gets its own bounded queue, the same events and concurrent replies. Bots and builders use the same four events and three requests. There are no modes or subscriptions. Skip unwanted data by frame length.

**Wire upgrade from `de6b3fd`.** Update readers together with the server. TURN is now a full forecast and EXECUTED ends with a state root. Rebuild the existing SEND guard from the first forecast entry. HEAD, FINALIZED, READ and SEND retain their encodings. No database migration is required.

All integers are little endian except 32-byte EVM values, which are big endian. A frame is a u32 length excluding itself, a u8 kind, a u64 request ID and a payload. Events use ID zero. Give each outstanding request a distinct nonzero ID. Match replies by ID even when events or other replies arrive first. A blob is a u32 length and that many bytes. Counts are u32, flags are u8 and hashes are 32 bytes.

### Stream

| Kind | Payload in wire order |
|---|---|
| `0x90 HEAD` | Post-block clock, finalized header RLP blob, remaining prior hashes in descending height order |
| `0x91 EXECUTED` | Backfill flag, post-block clock, exact inner block RLP blob, state changes, post-execution state root (32 bytes) |
| `0x92 FINALIZED` | Inner block hash, receipt count, receipts in transaction order |
| `0x93 TURN` | Preferred parent and rolling 30-second forecast, or empty to withdraw preference |

Read HEAD once the node has validated the checkpoint context. The header gives height H and H−1's hash. The remaining hashes run from H−2 down through max(0, H−256). The clock is three u64 values in order, seconds, fraction and excess. Recover its configuration from the matching header's target and minimum price exponents. For the actual execution base fee, use `sae::clock::step(&parent_clock, &header, 0)?.base_fee`. The signed header carries a bound.

Outstanding verified executions follow HEAD in parent-first order, then the current turn if known. Decode the inner block with `sae::header::decode_block` for height, hash, parent and ordered transactions. EXECUTED describes a successful retained candidate or a backfill block. Every FINALIZED has a matching EXECUTED on the connection. Discard incompatible branches after finalization. Follow TURN for preference even if the height stays the same. A turn can disappear or change without a block.

FINALIZED streams one receipt per transaction in the matching EXECUTED block, including failed transactions and backfill. An empty block has a zero count. Each receipt contains a status byte (1 success, 0 failure), billed gas used by this transaction as u64, then a log count and the logs in execution order. Each log contains the emitting address (20 bytes), topic count, topics (32 bytes each) and a data blob. All counts and blob lengths are u32. Match transactions by position and number logs consecutively from zero across the block. Readers that only need the hash can skip the rest of the frame. Live receipts work with HTTP disabled.

State changes start with an account count. For each account read address (20 bytes), change (u8, 0 unchanged, 1 deleted, 2 set), account only for 2, storage wipe flag, slot count and pairs of normalized slot and value (32 bytes each). Apply wipes before assignments. Zero clears a slot. Finish with a code count and pairs of code hash and deployed runtime code blob. An account is nonce u64, balance (32 bytes), code hash and multicoin flag. After the last code pair, read the block's own execution root. The state root inside the RLP header can belong to an earlier settled block.

Only finalized state can be read. Apply branch writes locally. A client must check freshness and wait for its own prerequisites before acting. On disconnect, discard speculation and the previous turn, reconnect and rebuild from the new HEAD. The server disconnects slow readers and resets connections when it loses the active proposal graph. Finalized events from before HEAD are available only through retained HTTP data. A pruned `--serve-only` checkpoint has no header feed. Use HTTP `eth_blockNumber` to select its fixed height.

### TURN

Each TURN replaces the previous forecast in full. An empty payload clears both parent and route. With a parent and zero entries, clear the route. Offsets below start at the first payload byte, after kind and request ID.

| Offset | Field | Encoding |
|---|---|---|
| 0 | Preferred C-Chain inner hash | 32 bytes |
| 32 | Preferred ProposerVM wrapper ID | 32 bytes |
| 64 | Parent wrapper Unix time in seconds | u64 |
| 72 | Parent wrapper P-Chain height | u64 |
| 80 | Parent Granite epoch P height, epoch number, start Unix seconds | u64, u64, i64. All zero when absent |
| 104 | Observed P-Chain tip | u64 |
| 112 | Recommended P-Chain height for the child wrapper | u64 |
| 120 | Entry count | u32 |
| 124 | Forecast entries | 44 bytes each |

Each entry is C-Chain height u64, projected Unix milliseconds u64, proposer slot u64 and raw proposer node ID (20 bytes). The first entry uses the parent's validator set at the earliest eligible time at or after now. Later entries assume minimum spacing, the same delay vote and the recommended child validator set. The recommendation uses the local PlatformVM acceptance window and never goes below the parent P height. It can lag the observed tip.

A time refresh can change projections without changing the first proposer. Bots can ignore refreshes when the inner hash, first proposer and first slot stay the same. Builders must also track the outer ID. Two different wrappers can share an inner hash.

### Requests

| Kind | Request payload | Success payload |
|---|---|---|
| `0x10 READ` | Exact finalized height u64, count, tagged keys | Values in request order |
| `0x11 SEND` | Preferred inner hash, first proposer ID (20 bytes), first slot u64, count, signed transaction blobs | Local write time in Unix ns, u64 |
| `0x12 TEMPLATE` | Preferred outer ID (32 bytes), candidate C-Chain Unix milliseconds u64 | 384 bytes of settlement and pricing data |

| READ tag | Key | Value |
|---|---|---|
| 1 | Address (20 bytes) | Presence flag, then account if present |
| 2 | Address (20 bytes), normalized slot (32 bytes) | Value (32 bytes), zero for absent storage |
| 3 | Runtime code hash | Presence flag, then code blob if present |

Replies are `0x40` success, `0x41` error with a UTF-8 blob, `0x42` future height or template context unavailable, `0x43` expired height or `0x44` uncertain write. Only success and error carry payloads. Requests are limited to 4 MiB. READ takes 1 to 65,536 keys in one pinned view and returns up to 32 MiB. Use HTTP for historical reads beyond the live window.

For a nonempty forecast with at least one entry, the 60-byte SEND guard is `turn[0:32] + turn[148:168] + turn[140:148]` using half-open byte slices of the payload. SEND takes 1 to 4,096 signed transactions within the network message limit. The writer checks the preferred parent, proposer and slot after acquiring the peer connection. It makes one ordered PushGossip attempt without retry or fallback. An error reply means refusal before writing. An uncertain write or lost reply may already have reached the peer. Local write success guarantees neither inclusion nor execution order.

### TEMPLATE

Use the exact preferred wrapper ID and the timestamp intended for the child. The node selects the last execution finished by candidate time minus five seconds on that branch. It can use verified ancestors awaiting finality. The receipt trie and bloom cover only blocks newly settled since the parent, in block and transaction order.

| Success offset | Field | Encoding |
|---|---|---|
| 0 | Settled C-Chain height | u64 |
| 8 | State root after that execution | 32 bytes |
| 40 | Settled clock seconds, numerator and excess | 3 × u64 |
| 64 | Receipts root | 32 bytes |
| 96 | Logs bloom | 256 bytes |
| 352 | Child gas limit | u64 |
| 360 | Worst-case base fee for the signed header | u64 |
| 368 | Actual base fee for local EVM execution | u64 |
| 376 | Recommended child P-Chain height | u64 |

The server rechecks preference and the child P height after computing the result. A stale wrapper, a changed preference during calculation, a candidate before the minimum delay or a full gas queue returns `0x41`. Missing preference, pending execution or an incomplete settlement window after startup returns `0x42`. Wait for fresh context before retrying.

For a pre-signing check, request TEMPLATE again with the same wrapper and time. Enforce your own deadline, compare the recommendation and discard the result on a conflicting TURN or a disconnect. A reply cannot reserve a proposer slot or guarantee future preference. The builder chooses transactions, executes them locally, constructs the child epoch and signs. No template is broadcast.

## HTTP JSON-RPC

HTTP is off by default. Add `--rpc 127.0.0.1:9650` for a trusted local endpoint. HTTP and socket clients can use the same process. Outside clients need their own access control. POST a JSON-RPC 2.0 request or batch to `/` or `/ext/bc/C/rpc`. Use positional parameters and Content-Length. The server accepts request bodies up to 2 MiB and closes the connection after the response.

| Data | Methods |
|---|---|
| Node and state | `web3_clientVersion`, `net_version`, `eth_chainId`, `eth_blockNumber`, `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` |
| Connected sender | `eth_sendRawTransaction` makes one attempt to the next proposer |
| Archived blocks | `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getBlockTransactionCountByNumber`, `eth_getBlockTransactionCountByHash` |
| Archived transactions | `eth_getTransactionByHash`, `eth_getTransactionByBlockNumberAndIndex`, `eth_getTransactionByBlockHashAndIndex`, `eth_getTransactionReceipt` |
| Recent or archived results | `eth_getBlockReceipts`, `eth_getLogs` |
| Archived execution | `eth_call`, `eth_estimateGas`, `debug_traceCall`, `debug_traceTransaction`, `debug_traceBlockByNumber`, `debug_traceBlockByHash` |

With HTTP enabled, the node also keeps the latest 256 execution results in memory. Use `eth_getBlockReceipts` for missed blocks by height or inner hash. A pruned restart begins with an empty receipt window. A missing receipt set returns null and a log range with a gap returns an error. Use an archive for backtests.

For a cold inventory, GET `/inventory/H` on the same HTTP port using a decimal finalized height. A missing live view returns HTTP 404. Decode the chunked octet stream as the 32-byte block hash followed by tagged records. Tag 3 precedes a known runtime code hash. Tag 2 precedes three 32-byte words, the address hash, slot hash and nonzero value. Fetch code with READ at H. Pin dependent requests to H and discard the whole build on a mismatched hash, an expired view or an incomplete HTTP body. Use a separate `--serve-only` copy for long builds.

Latest, safe and finalized refer to the local finalized height. An archive RPC tip advances once that block is readable in the archive. During catch-up it can be behind the network. Pending state is unavailable. With `--archive`, `adn_getArchiveRange` returns `firstState`, `firstBlock` and `latest` in hex. The predecessor state is available for replay. A missing block or transaction returns null, and an unavailable state or incomplete log range returns an error.

The canonical header can settle earlier executions. Use `executionBaseFeePerGas`, `executionGasUsed` (including atomic operations) and `executionStateRoot` for the block's own execution. `adn_getProposerContext` takes a block number or tag and returns its signed wrapper, proposer and slot, parent timing, P heights and validator weights. Node IDs are hex bytes.

A sequential indexer can read `adn_getArchiveRange`, then request each block with receipts and traces. Use `callTracer` for full blocks. For example, after exporting `HEIGHT` as a retained hex height, run

```sh
curl -sS http://127.0.0.1:9650/ext/bc/C/rpc -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"debug_traceBlockByNumber","params":["'"$HEIGHT"'",{"tracer":"callTracer"}]}'
```

Traces are computed on demand from parent state. Replay checks gas and receipts before returning results. Transaction tracing replays the containing block. The server also supports `prestateTracer`, `noopTracer` and step logging up to 250,000 gas per call or block. Step logging excludes memory and return-data snapshots. A transaction trace uses the budget of the whole block. Request smaller ranges if a log query exceeds the result limit. Historical proofs and client-supplied tracers are unsupported.

## Storage

The writer publishes the view and notifies clients before syncing history, new code and restart metadata, then commits Firewood. A pruned node retains up to 513 recent finalized views and normally wakes the Firewood writer after 256 state changes. An archive retains up to 4,097 views and wakes the writer after about 2,048 changes. Both reopen at a single persisted state and refill the live window as blocks arrive. A repeated root may not advance that counter. Pruned nodes retain no on-disk diffs. Keep the complete state directory across restarts.

Archive mode adds an LZ4-compressed Fjall database per Monday UTC week of block time. A finalized block, previous state values, proposer metadata, receipts and lookup indexes are atomic within one week. Historical reads find the first change strictly after the requested height. Shutdown leaves the open week resumable. The archive contains replay inputs, with no stored traces or historical tries.
