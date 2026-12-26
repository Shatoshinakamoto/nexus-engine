# Fourth mode Domain XIV: engine quality columns (6, 8, 14, 16, 17, 19)

Added 2026-12-12. Code: [`crates/nexus-runtime/src/xiv_engine.rs`](../../crates/nexus-runtime/src/xiv_engine.rs) (shared with
nexus-proxy through `#[path]`), [`crates/nexus-runtime/src/xiv_engine_host.rs`](../../crates/nexus-runtime/src/xiv_engine_host.rs)
(runtime savepoint participant + canary runner), hooks in [`xiv_layer.rs`](../../crates/nexus-runtime/src/xiv_layer.rs),
attribution points in `xiv_growth.rs`, the width factor in `ram_ceiling.rs`.

## 1. Overview

The Domain XIV deep API grid crosses 80 endpoints with 25 quality columns (`CAP-14861..CAP-16860`,
id = 14861 + endpoint_idx × 25 + column − 1). The opt-in quality layer ([`fourth-mode-domain-xiv-quality-layer.md`](./fourth-mode-domain-xiv-quality-layer.md))
already covers the HTTP-shaped columns. This page covers six columns that need the engine underneath:

| Column | Title (encyclopedia) | Request header | What it does |
|---|---|---|---|
| 6 | Zero-Copy Binary NEXUS-Wire v1 & Shared-Memory Transport | `x-nexus-wire: shm`, `x-nexus-wire-in: art_<12 hex>` | The answer is written once to a content-addressed file `art_<first 12 hex of SHA-256>` in the operator's shared-memory folder; the HTTP answer is a small descriptor. A POST body can be passed the same way. |
| 8 | Transactional SQLite Savepoint & `cognitive_revert` Hook | `x-nexus-savepoint: 1` | State captured before the handler; any downstream failure restores it exactly; every call journaled in a SQLite undo journal. |
| 14 | Neural Stack-Trace & Micro-Cell Attribution Footer | `x-nexus-attribution: 1` | The `cell_l*_k*` micro-cells and SEG 4 engram nodes the call touched, in footer headers. |
| 16 | Hardware Proprioception Backpressure & Graceful Degradation | `x-nexus-backpressure: 1` (or `NEXUS_XIV_BACKPRESSURE_ALWAYS=1`) | RAM / thermal / battery headroom gives a width factor and concurrency cap; `#B` steps down, overload is shed with `503` instead of an OOM kill. |
| 17 | Deterministic Seed & Bit-Exact Integer Accumulator Lock | `x-nexus-deterministic: 1` (+ `x-nexus-seed`) | Canonical fixed-point JSON answer and its SHA-256 digest; the same calls give the same bytes on any machine. |
| 19 | Automated Canary Regression Pre-Commit Check | `x-nexus-canary: 1` | The operator's sealed 128-prompt canary suite runs after the handler; a regression rolls the call back (`409 canary_regression`). |

Without these headers nothing changes: the layer passes requests through untouched.

## 2. How it works

```mermaid
sequenceDiagram
  participant C as Caller
  participant L as xiv_layer
  participant E as xiv_engine
  participant H as Handler
  participant S as Host (runtime state / growth plane / files)
  C->>L: request + quality headers
  L->>E: parse + validate (fail closed)
  E->>E: proprioception admission (16)
  L->>E: wire-in body (6)
  L->>E: begin savepoint (8/19)
  E->>S: snapshot + journal row "open"
  L->>H: run inside per-call scope (attribution 14, seed 17, width factor 16)
  H-->>L: answer
  L->>E: fault / handler error / canary gate (19)
  E->>S: restore (cognitive_revert) or commit, journal row closed
  L->>E: deterministic lock (17), attribution footer (14)
  L->>E: wire-out (6)
  L-->>C: answer or descriptor
```

- **Wire (6).** `NEXUS_XIV_WIRE_DIR` names the folder (use a tmpfs such as `/dev/shm/nexus-wire` on Linux so the file lives in
  shared memory). It is created `0700`; artifacts are written `0600` to a temp name, then renamed, so a reader never sees a torn
  file. At most 256 artifacts per process are kept (oldest removed). The descriptor is
  `{"wire":"nexus-wire-v1","transport":"shm-file","art","len","sha256","status","content_type","request_sha256"}`
  (`application/vnd.nexus.wire+json`). The client maps `<folder>/<art>` itself; the HTTP status is the handler's status.
- **Savepoint (8).** The runtime participant (`RuntimeSavepointHost`) captures the Cognitive Git repository (SSM neural state),
  dataset ledger, active sweeps, clusters, safeguards, tuning config, quorums, governor, P2P sweep peers, the growth plane
  (cells, answers, overlay, mounted SEG 4 packs, tombstones, traces, schedules) and every file under `<models>/.growth` and
  `<models>/.engrams`. A failure (handler 4xx/5xx, an injected fault, a failed canary gate) restores all of it, re-persists the
  state file and checks that the state digest equals the pre-image; otherwise `500 savepoint_restore_failed`. Savepoint calls
  are serialised by one gate. The SQLite undo journal (`xiv_savepoints`: before/after digest, outcome, reason) is in memory
  unless `NEXUS_XIV_SAVEPOINT_JOURNAL=<path>`; the `open` row is committed before the handler runs and each outcome update runs
  inside a SQLite `SAVEPOINT`. Read it at `GET /v1/nexus/layer/savepoints`.
- **Attribution (14).** A per-call scope (tokio task-local, carried into blocking threads by `xiv_engine::spawn_blocking`)
  collects ids. The growth plane records: cells created by consolidate, the routed cell of every plane answer, the parent and
  children of mitosis, dormant cells of apoptosis, revoked cells of unlearn, cells named by a stack-trace read; SEG 4 nodes
  for engram mount (`seg4:<pack>`), query hits, respond citations and unlearn tombstones (`seg4:<pack>#<key>`). Headers:
  `x-nexus-cells`, `x-nexus-engram-nodes` (`none` when empty, first 64 listed), `x-nexus-attribution`
  (`cells=N;engrams=M;truncated=…;digest=<16 hex>`).
- **Backpressure (16).** `power_budget` reads `/proc/meminfo`, thermal zones and the battery on Linux (or
  `NEXUS_XIV_PROPRIO_ROOT` laid out like `/`), and RAM and the battery on Windows.
  Width factor 1.0 / 0.75 / 0.5 / 0.25 → level 0..3; concurrency cap = cores × factor. Level 3 sheds every non-GET
  call (`503 backpressure_shed`, `retry-after: 5`); above the cap any call is shed (`retry-after: 1`). The slice planner
  (`ram_ceiling::fit_now`, used by `slices/configure` and `sweeps/start`) uses the probe's available RAM × factor, so `#B` is
  halved further under pressure. `x-nexus-proprioception: factor=…;level=…;ram_free=…;concurrency=…;measured=…`.
- **Deterministic lock (17).** The handler runs with `x-nexus-seed` in scope (`xiv_engine::det_seed()`). A JSON answer is
  re-encoded: keys sorted, integers unchanged, every other number snapped to a multiple of 2^-24 (IEEE multiply by a power of
  two is exact, then round-half-even) and printed as the exact decimal of that integer ÷ 2^24 using 128-bit integer
  arithmetic. `x-nexus-output-digest` = SHA-256 of the bytes; `x-nexus-deterministic: fixed-q24` (or `raw` for non-JSON).
- **Canary (19).** `NEXUS_XIV_CANARY_SUITE=<file>` (`{"model","baseline_pass_rate","tolerance","max_tokens","sealed_sha256","prompts":[{"prompt","expect"}…]}`)
  or `xiv_engine_host::install_canary`. Exactly 128 prompts; sealed with the `NX-SEG5-CANARY` hash of `CanarySuite`. After the
  handler (inside the savepoint) every prompt runs greedily on the model; the call commits only if the handler succeeded and
  `rate + tolerance ≥ baseline`. `x-nexus-canary: pass|regression;rate=…;baseline=…;prompts=128;sealed=<16 hex>`.

- **Canary on nexus-proxy.** The same file, read when the router is built (`xiv_proxy_canary.rs`, at most 4 MiB). The proxy
  holds no model, so every prompt goes to the upstream that serves the suite's `model` (`POST /api/generate`, `stream:false`,
  temperature 0, seed 0, `num_predict` = `max_tokens`), 30 s per prompt, 1 MiB per answer, 10 minutes per run, under the
  offline switch. With the mock upstream on, no suite is installed. It costs 128 upstream generations per gated call.
- **Streams (6, 17, 19).** A streamed answer is stored and forwarded when one of these is asked for; see the
  [quality layer page](fourth-mode-domain-xiv-quality-layer.md#streams-cancel-and-the-proxy-canary-2026-12-26).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Path traversal / symlink planting in the wire folder | names must match `art_[0-9a-f]{12}`; `symlink_metadata` refuses non-regular files; folder `0700`, files `0600` | CWE-22, CWE-59, CWE-276 |
| Swapped artifact | input bytes must hash to the name | CWE-345, NIST SI-7 |
| Half-applied state after a failure | full snapshot + digest-checked restore; restore failure is reported, never silent | NIST SI-7, SC-24 (fail secure) |
| Lost audit of reverts | SQLite undo journal, parameterised SQL | NIST AU-3, AU-10, CWE-89 |
| Header injection via ids | attribution ids allow-listed `[A-Za-z0-9._:-#]`, ≤ 128 chars, ≤ 64 per header | CWE-113 |
| OOM kill / DoS under load | proprioception shedding before buffering; width factor only lowers budgets | CWE-400, CWE-770, NIST SC-5, SC-6 |
| Silent regression committed | sealed canary suite (tamper-evident), rollback on regression | CWE-345, NIST SI-7 |
| Fault injection abused | refused (`403 fault_injection_disabled`) unless the operator sets `NEXUS_XIV_FAULT_INJECTION=1` | NIST CM-7 |
| Unauthenticated use | the layer runs behind the management guard; no column widens access | CWE-306, NIST AC-3 |

## 4. How to use it

```bash
# Operator settings (all optional)
export NEXUS_XIV_WIRE_DIR=/dev/shm/nexus-wire        # column 6
export NEXUS_XIV_SAVEPOINT_JOURNAL=$HOME/.nexus/xiv-savepoints.db   # column 8 (default: in memory)
export NEXUS_XIV_CANARY_SUITE=$HOME/.nexus/canary-128.json          # column 19
export NEXUS_XIV_BACKPRESSURE_ALWAYS=1                # column 16 on every call

# Answer through shared memory (these routes are on the runtime, default port 11436, not on the proxy)
curl -s -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H "x-nexus-wire: shm" \
  http://127.0.0.1:11436/v1/nexus/state/commits
# -> {"wire":"nexus-wire-v1","art":"art_3f1c…","len":…}; read /dev/shm/nexus-wire/art_3f1c…

# A state change that is reverted if anything fails afterwards, with the canary gate
curl -s -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H "x-nexus-savepoint: 1" -H "x-nexus-canary: 1" \
  -H "content-type: application/json" -d '{"branch_name":"try","ssm_delta":[1.0]}' \
  http://127.0.0.1:11436/v1/nexus/state/fork

# Reproducible answer with digest
curl -si -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H "x-nexus-deterministic: 1" -H "x-nexus-seed: 7" \
  http://127.0.0.1:11436/v1/nexus/growth/certificate | grep -i x-nexus-output-digest
```

## 4a. On nexus-proxy

The proxy compiles the same `xiv_engine.rs` (via `#[path]`). Its savepoint participant is
[`crates/nexus-proxy/src/xiv_proxy_host.rs`](../../crates/nexus-proxy/src/xiv_proxy_host.rs): a snapshot is a private in-memory
copy of the SQLite-NX database (when `NEXUS_SQLITE_NX=1`) and of the proxy store (memories, airlock archive, audit chain), made
with the SQLite online-backup API, plus a copy of the MCP grid's pinned tool fingerprints and staged pipe artifacts
([`crates/nexus-store/src/sqlite_nx/xiv_savepoint.rs`](../../crates/nexus-store/src/sqlite_nx/xiv_savepoint.rs)); restore copies
both images back into the live connections, so a file-backed database stays the same file. The content digest zeroes the
SQLite header's change counter and version fields so it names content only. Images are capped at 256 MiB each (larger refuses
the savepoint, fail closed) and never written to disk. The journal is served at `GET /v1/nexus/layer/savepoints` behind the
management token, like the other layer routes. The same env switches apply (`NEXUS_XIV_WIRE_DIR`, `NEXUS_XIV_PROPRIO_ROOT`,
`NEXUS_XIV_FAULT_INJECTION`, `NEXUS_XIV_BACKPRESSURE_ALWAYS`).

## 5. Dependencies

No new crates. Uses `tokio` (task-local), `rusqlite` 0.43 (bundled; already pinned, RUSTSEC-2026-0459 fixed), `sha2`, `hex`,
`serde_json`, and the existing `power_budget` and `fourth_mode_growth::CanarySuite`. CVE status: unchanged lockfile (no new
dependency), checked 2026-12-12.

## 6. Limitations and known risks

- **Which cells are ticked.** Runtime grid endpoints (68 routes, incl. `slices/pin` and `convert/linearize-ssm` since
  2026-12-12; the grid sends them the generic `{}` body, so no cell depends on a real memory pin and none is Windows-only):
  columns 8, 14, 16 on all 68; column 6 on all 68 and column 19 on all 68 (the streams are stored and forwarded for them);
  column 17 on 67 (not `slices/telemetry`, which reports live process memory that no lock can make reproducible). Proxy
  endpoints (12 routes: db twin/query/bitemporal/migrate-dryrun, airlock ingest, artifacts slice/exists, MCP tools
  route/pin/pipe, WASI synthesize): columns 6, 8, 14, 16, 17 and 19 on all 12 (the savepoint image also holds the MCP
  grid's in-memory pins and pipe artifacts; the WASI synthesize approval gate only signs cards and keeps no per-call state).
- **Wire transport** is a shared-memory *file* (tmpfs) plus descriptor over HTTP; `memfd` descriptor passing over a Unix
  socket is not built. The handler still produces its JSON once; only the socket copy is skipped.
- **Savepoints** serialise savepoint calls but not other callers: a non-savepoint call that changes state while a savepoint
  call is open is undone by that call's rollback. Use savepoints for all writers when that matters. State outside the captured
  set (model files other than the staged outputs of `convert/stream` and `chimera/graft`, other folders, external
  services) is not rolled back. The state-patch database is in the set, and counts towards the 64 MiB cap. Capture is bounded (1,024 files, 64 MiB); a larger
  state refuses the savepoint (`503 savepoint_failed`) before the handler runs.
- **Deterministic lock** fixes the encoding and the seed; a value computed differently by two machines by more than 2^-24, or a
  live reading (clocks, memory), still differs. Cross-machine check so far: two independent servers on one x86-64 Linux host;
  ARM / macOS / Windows comparison is a PC/other-machine check.
- **Canary suite** is an operator file in the sealed SEG 5 canary format; it is not read from inside a `.nxm` SEG 5 segment yet.
  It costs one greedy generation per prompt per call. On the proxy the suite tests the upstream model, not the proxy code.
- **Attribution** lists what the instrumented code paths touch (growth plane and SEG 4 packs). Routes that do not use micro-cells
  report `none`.

## 7. Troubleshooting

| Answer | Cause | Fix |
|---|---|---|
| `501 wire_not_configured` | no `NEXUS_XIV_WIRE_DIR` | set it to an existing owner-only folder |
| `422 wire_artifact_tampered` | file bytes do not hash to the name | write the file as `art_<first 12 hex of its SHA-256>` |
| `403 fault_injection_disabled` | `x-nexus-fault` without the operator switch | only for tests: `NEXUS_XIV_FAULT_INJECTION=1` |
| `503 savepoint_failed` | state too large or unreadable | shrink `.growth` / `.engrams`, check permissions |
| `501 canary_not_configured` | no suite installed | set `NEXUS_XIV_CANARY_SUITE` (exactly 128 prompts) |
| `503 backpressure_shed` | low headroom or too many calls | retry after `retry-after`; free memory |

## 8. Test evidence

- `crates/nexus-runtime/tests/fourth_mode_xiv_engine_layer.rs` (one test per column, looping every runtime endpoint) and the
  unit tests in `xiv_engine.rs`. Run folder: `HistoryTest/runs/2026-12-12_135018Z_fourth-mode-caps_c0ca68d` (44/44).
- `crates/nexus-proxy/tests/fourth_mode_xiv_proxy_engine.rs` (columns 6, 8, 14, 16, 17 on the proxy endpoints, including a real
  SQLite-NX claim, an airlock archive and an MCP pipe artifact rolled back by an injected fault). Run folder: see the CHANGELOG entry of 2026-12-12
  "Domain XIV engine columns on nexus-proxy".
