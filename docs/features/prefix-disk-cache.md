# Prompt-prefix KV kept on disk (NXDB-32)

## 1. Overview

Agents and workflows send the same long system prompt, tool list or template again and again. The in-RAM prefix
cache (`NEXUS_PREFIX_CACHE`, LC-40, [serving-runtime.md §8](./serving-runtime.md)) already reuses the KV of a prompt
that starts the same way, but it is empty after every restart. On CPU, recomputing a 2,000-token prefix costs tens
of seconds before the first token. With `NEXUS_PREFIX_DISK_DIR` set, the runtime also keeps those prefixes on disk,
so the first request after a restart reads the KV instead of recomputing it, and the answer is unchanged.

Opt-in. Plan row NXDB-32 in the nexus-database plan (`docs/roadmap/NXDB-ARCHITECTURE-PLAN.md`); code in
`crates/nexus-runtime/src/prefix_disk.rs` and `engine.rs` (`NexusEngine::disk_prefix`, `attach_prefix_disk`).

## 2. How it works

```mermaid
flowchart LR
  R[request] --> P{RAM prefix hit?}
  P -- yes --> G[generate]
  P -- no --> D{disk file for the longest whole-page prefix?}
  D -- no --> C[cold prefill] --> G
  D -- yes --> V[size cap, SHA-256, header, layout] --> F[recompute first page, compare bit for bit]
  F -- equal --> A[adopt into RAM cache, prefill only the rest] --> G
  F -- differs --> X[delete file, count rejected] --> C
  P -- reuse of a RAM entry --> W[background write: temp, fsync, rename]
```

* **When a prefix is written.** Only after the RAM cache has served it once (proven reuse), so one-off prompts never
  touch the disk; `NEXUS_PREFIX_DISK_ADMIT=always` writes at the first insert instead. A prefix shorter than
  `NEXUS_PREFIX_DISK_MIN_TOKENS` (default 256) is never written. The write runs on a background thread from the RAM
  entry's shared, immutable pages, so the request does not wait for it.
* **Where.** `<dir>/<model key, 32 hex>/<SHA-256(model key || tokens), 64 hex>.nxkv`. The model key is SHA-256 of
  the format name, the model file's canonical path, size and modification time, so a replaced or rewritten model
  file gets a new folder and old prefixes are never looked at.
* **File format `nxkv-prefix-v1`.** Magic `NXKVPFX1`, u32 header length, header JSON (format, model key, token
  count, page size, per layer: values per token and KV page format), the prompt token ids (u32 LE), then per layer
  the key side and the value side, then a SHA-256 of everything before it.
* **Rows in the cache's own format (NXDB-81, 2026-12-26).** A side holds the KV pages' own bytes. Nothing is decoded
  and quantized a second time, so the cache that comes back is the same cache. All numbers are little endian.

  | `NEXUS_KV_DTYPE` | One side, in this order | Header keys of the layer |
  |---|---|---|
  | `f32` | every row as `f32` | `stride`, `store` |
  | `f16` | every row as halves (as `f32` when one page was widened) | and `half` for halves |
  | `int8c` | page 0 as exact `f32`; int8 codes; `f32` scales | and `group` (values per scale) |
  | `k8v5` | page 0 as exact `f32`; keys: int8 codes, half scales; values: low four bits, fifth bits, half scales, half minimums | and `group` (head size) |
  | `k8v5`, head size it cannot rotate | page 0 as exact `f32`; halves | and `half` |

  A latent layer (DeepSeek-V2/V3, GLM) has one row per token that is both key and value, so it has one side and the key
  `latent`. For `int8c` and `k8v5` the header also has `page0`, a SHA-256 of the exact first page: later keys were
  centred on that page's mean, so a longer file only builds on one with the same value.
* **Older files and runtimes.** Files from before 2026-12-26 still load (`f16` rows as `f32`, a latent row twice).
  Older runtimes skip files with the new header keys and still read `f32` files of ordinary models.
* **Changing the format.** A file only serves sessions with its own `NEXUS_KV_DTYPE`. The first request that matches a
  file in another format deletes it, runs cold, and the prefix is written again after its next reuse.
* **Lookup.** On a RAM miss, the longest file whose tokens are a whole-page prefix of the new prompt is loaded. Its
  KV is checked (below), adopted into the RAM cache (so later requests hit RAM), and only the rest of the prompt is
  prefilled.
* **Chained files (BSL-14b, 2026-12-13).** A prefix that extends one already on disk (the next turn of the same
  conversation) is written as a `nxkv-prefix-v2-chain` file: same layout, plus `parent` (the shorter file's name),
  `parent_tokens` and `depth` in the header, and only the rows of the tokens past the parent. Loading follows the chain
  back to its root (at most 64 files): every file passes its own size, SHA-256 and header checks, each child's token ids
  must start with exactly the joined parent tokens and use the same layer layout, and the rows are joined root first;
  the first-page recompute then runs as before. Eviction only takes *leaves* (files nothing extends), and a hit or a new
  child marks its whole chain as recently used, so no kept file loses a parent; a rejected file takes the files that
  extend it with it. Older runtimes refuse chained headers (unknown keys), so they never half-read one.
  `NEXUS_PREFIX_DISK_CHAIN=0` writes whole files only. The idea follows Basalt's conversation store (MIT, Jesús Gulfo:
  a later turn writes only its new blocks); NEXUS chains per-turn files instead of Basalt's per-block files.
* **Free-space floor (BSL-14a).** A write is skipped (counter `skipped_floor`) when the folder's volume would keep less
  than `NEXUS_PREFIX_DISK_FLOOR_MIB` free (default 4096, as Basalt; 0 = off). An unreadable figure does not block.
* **Limits.** Total bytes (`NEXUS_PREFIX_DISK_MIB`, default 4096; oldest file evicted first), daily write budget
  (`NEXUS_PREFIX_DISK_WRITE_MIB_DAY`, default 4096, tracked in `write-ledger.json` in the folder, so drive wear stays
  bounded like other NXDB background writers), entry count, header, token and layer caps.
* **Counters.** `GET /api/ps` -> `models[].nexus_serving.prefix_disk`: `entries`, `bytes`, `hits`, `hit_tokens`,
  `load_ms_total`, `rejected`, `writes`, `write_bytes`, `skipped_budget`, `skipped_floor`, `write_errors`, `evicted`
  (counts only).

Measured (cloud, Qwen2.5-0.5B Q8_0, one 8-turn chat with a 900-token system prompt, 2026-12-13): whole files wrote
194.7 MB for a conversation whose last prefix holds 1,376 tokens; chained files wrote 33.9 MB (-83 %), the same 7
entries. After a restart both served the 1,376-token prefix from disk with the same reply; first-token time over 3
restarts was 1.13-1.82 s chained vs 1.14-1.31 s whole (median 1.43 vs 1.26 s: reading 7 files instead of 1 costs a
little; both far below a cold prefill).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A damaged or edited file changes answers | SHA-256 trailer over the whole file, checked before parsing; header validated (format, model key, layout, KV format); the first page of KV is recomputed with the loaded model and must match bit for bit, else the file is deleted | NIST SI-7, CWE-345, CWE-353 |
| Another model's (or precision's) KV used by mistake | Model key in the folder name and header; the first-page recompute also catches a swapped file under the same name (tested with Q8_0 vs Q4_0 of the same weights) | NIST SI-7 |
| Prompt content readable at rest | Folder created owner-only (0700, files 0600 on Unix); symlinked folders and files refused; opt-in; **no encryption at rest** (accepted risk: put the folder on an encrypted volume) | CWE-312, CWE-59, NIST SC-28 (not met by this feature alone) |
| Cross-user leakage or timing side channel on a shared node | Refused in the `p2p-ai` profile (`prefix_disk::forbid()`), like the RAM prefix cache | CWE-208, CWE-200 |
| Disk filling or drive wear | Byte cap with eviction, daily write budget, entry cap, minimum prefix length, reuse-based admission | CWE-400, CWE-770 |
| Path tricks | File names are hex digests computed by the runtime; only `[0-9a-f]{64}.nxkv` regular files directly in the model folder are read | CWE-22 |
| Torn or racing writes | Temp file created with `create_new`, fsync, rename; content-addressed names are never overwritten | CWE-367, CWE-404 |
| Oversized allocations from a hostile header | Checked arithmetic and caps before any allocation; exact file length required | CWE-190, CWE-789 |
| A planted file with odd header keys, or codes centred on another first page | Only the layouts in section 2 are accepted; scale group and shape must equal the session's; `page0` is computed again from the rows; scales and halves that are not finite are refused | CWE-20, CWE-345, CWE-754 |
| Paths or prompts in logs | Errors are logged without paths or token ids; `/api/ps` shows counts only | CWE-532, CWE-200 |

## 4. How to use it

```sh
mkdir -p ~/.local/state/nexus-prefix            # optional: the runtime creates it owner-only
NEXUS_PREFIX_DISK_DIR=~/.local/state/nexus-prefix \
  target/release/nexus-runtime serve --models-dir ~/models --port 11434
# second request with the same system prompt writes it; after a restart the first such request reads it
curl -s localhost:11434/api/ps | jq '.models[].nexus_serving.prefix_disk'
```

Write at first sight (for a known template), with a smaller cap:

```sh
NEXUS_PREFIX_DISK_DIR=/srv/nexus/prefix NEXUS_PREFIX_DISK_ADMIT=always NEXUS_PREFIX_DISK_MIB=1024 \
  target/release/nexus-runtime serve --models-dir /srv/models
```

Benchmark (restart with and without the folder, same answer check):

```sh
python3 -I tests/real/runtime/prefix_disk_bench.py --model /path/model.gguf --out results.json
```

Environment variables: [environment-variables.md](../configuration/environment-variables.md) (`NEXUS_PREFIX_DISK_*`).
The RAM prefix cache must be on (the server default; not with continuous batching or `--profile p2p-ai`).

## 5. Dependencies

No new crate: `sha2` and `serde_json`, already pinned in the workspace; std otherwise.

## 6. Limitations and known risks

* Files are large with `f32`: about `2 x layers x kv_heads x head_dim x 4` bytes per token (Qwen2.5 0.5B: 24.6 KB/token,
  a 2,400-token prefix is 60 MB; 7B: 115 KB/token). `f16` takes half of that, `int8c` 27 % and `k8v5` 24 %. Those
  formats can change answers; the file itself adds no error ([kv-store.md](./kv-store.md)).
* A `k8v5` prefix with a widened page (a value its blocks cannot hold) is not written.
* A real DeepSeek-style model was not tested yet; the restart tests use small synthetic ones.
* No encryption at rest (see §3). Prompts may hold secrets: do not point the folder at shared or synced storage.
* Only whole KV pages (16 tokens) are reused; the rest of the prompt is prefilled as usual.
* The first-page recompute costs one 16-token forward pass per disk hit (small next to the prefill it saves).
* Chained files: a long chain loads several files (median first-token time +13 % in the 8-turn test); a damaged
  parent loses every file that extends it (they are deleted as rejected). Chains longer than 64 start a new root.
* Windows: owner-only permissions on the folder rely on the user profile's ACLs (no explicit ACL is set yet).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `prefix_disk` is `null` in `/api/ps` | `NEXUS_PREFIX_DISK_DIR` unset or empty, the RAM prefix cache is off, the `p2p-ai` profile, or [zero-retention ephemeral mode](nexus-runtime.md#zero-retention-ephemeral-mode), which keeps both off whatever the variables say |
| `writes` stays 0 | The prefix was not reused yet (default admission), is shorter than `NEXUS_PREFIX_DISK_MIN_TOKENS`, or the daily budget is used (`skipped_budget`) |
| `rejected` grows | Files failed their hash or first-page check (damaged, or the model changed in a way the key did not see); they are deleted and the request runs cold |
| Folder refused at start (`cannot restrict the prefix folder` / symlink) | It is a symlink, or its permissions cannot be set to owner-only (on Unix: a folder owned by another user); use a plain folder of your own |

## 8. Test evidence

* NXDB-81 sizes and times, 1,024 tokens and 27 layers, medians of five rounds (run
  [`2026-12-26_194759Z_runtime-nxdb81-formats_127a3d0`](../../HistoryTest/runs/2026-12-26_194759Z_runtime-nxdb81-formats_127a3d0/RUN.md)):

  | Cache | Bytes per token and layer | Write | Read |
  |---|---|---|---|
  | Latent 512 + 64, `f32`, before | 4,608 | 186 ms | 166 ms |
  | Latent, `f32` | 2,304 | 94 ms | 71 ms |
  | Latent, `f16` | 1,152 | 54 ms | 46 ms |
  | Latent, `int8c` | 639 | 29 ms | 25 ms |
  | 8 heads of 128, `f32` | 8,192 | 371 ms | 300 ms |
  | 8 heads of 128, `f16` (before: 8,192) | 4,096 | 182 ms | 164 ms |
  | 8 heads of 128, `int8c` | 2,207 | 112 ms | 90 ms |
  | 8 heads of 128, `k8v5` | 1,955 | 90 ms | 68 ms |

* NXDB-81 on a real model, Qwen2.5-Coder 1.5B Q4_K_M in the cloud (4 cores), a 976-token prefix, one run each (run
  [`2026-12-26_195505Z_runtime-nxdb81-real_127a3d0`](../../HistoryTest/runs/2026-12-26_195505Z_runtime-nxdb81-real_127a3d0/RUN.md)). The text after the restart
  equals the cold run in the same format; the answers are short, so the token-for-token proof is in the tests below.

  | Format | File | First text after a restart, no file | With the file |
  |---|---|---|---|
  | `f32` | 56.9 MB | 56.8 s | 2.8 s |
  | `f16` | 28.4 MB | 36.6 s | 1.7 s |
  | `int8c` | 15.4 MB | 38.4 s | 1.7 s |
  | `k8v5` | 13.6 MB | 40.1 s | 1.6 s |

* NXDB-81 cache tests `engine::latent_kv_tests` (6): every cache kind in every format comes back as the same cache and
  grows the same way; older rows load; hostile rows are refused.
* Unit tests `prefix_disk::tests` (12; five for NXDB-81: chains in every layout, the first-page rule, planted headers,
  misfitting rows, unchanged `f32` header): write/index/load round trip and checks, byte cap eviction and budget skip,
  owner-only folder and symlink refusal; BSL-14 free-space floor, chained growth (rows written once, whole load,
  restart, layout mismatch not chained, cascade on reject), tampered parent refused, leaf-only eviction.
* Integration tests `crates/nexus-runtime/tests/nxdb32_prefix_disk.rs` (6; three for NXDB-81: every format on ordinary,
  DeepSeek-V2 and V3 shapes while a chat grows across restarts, a changed format, older files): a prefix survives a restart and the
  output equals a cold run token for token; another model's engine (Q4_0 vs Q8_0) and a one-byte-damaged file are
  refused and deleted; a rewritten model file moves the key; prefix cache off ignores the folder.
* Real models: see the HistoryTest run linked in CHANGELOG (2026-12-12, NXDB-32); BSL-14 chain A/B `HistoryTest/runs/2026-12-13_155225Z_basalt-wave4_b00a920`.
