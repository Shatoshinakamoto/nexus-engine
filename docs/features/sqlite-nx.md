# SQLite-NX: fourth-mode embedded database engine (Domain VII)

Added 2026-12-07 by the thread "Build fourth-mode embedded database engine" (universal roadmap, fourth mode).
Code: [`crates/nexus-store/src/sqlite_nx/`](../../crates/nexus-store/src/sqlite_nx/mod.rs) (opt-in cargo feature
`sqlite-nx`), HTTP routes in [`crates/nexus-proxy/src/routes/db.rs`](../../crates/nexus-proxy/src/routes/db.rs)
(opt-in at run time with `NEXUS_SQLITE_NX=1`).

## 1. Overview

One SQLite file that an agent can use as a ledger, a search index, a code map and a scratch pad, without three
separate databases drifting apart:

| Part | What it gives | CAP ids verified (contract level) |
|---|---|---|
| Bitemporal claim ledger | every fact keeps *valid time* (when it is true) and *transaction time* (when we believed it); nothing is overwritten; "what did we believe on day T about day V" is one query | CAP-243 |
| Contradiction graph | `supports` / `contradicts` / `supersedes` edges between claims; an entity view always shows open contradictions | CAP-258 |
| Provenance lineage | claims point at exact byte ranges of stored sources (lines + SHA-256 of the span); lineage walks `supports` edges and re-checks every span | CAP-257 |
| Hybrid tri-engine query | FTS5 BM25 + float32 cosine + recursive-CTE graph walk, all inside one read transaction, fused with reciprocal rank fusion; as-of filtering; contradictions kept | CAP-242, CAP-540 (HTTP) |
| Code digital twin | Rust files parsed with `syn` into item AST nodes, symbols, call edges and intra-function taint flows; SHA-256 per file, Merkle root, incremental re-index on save; blast radius over the reverse call graph | CAP-246, CAP-247, CAP-539 (HTTP) |
| Read-only SQL sandbox | model-written `SELECT` runs under SQLite's own `sqlite3_set_authorizer`, over tenant views only | CAP-267 |
| Table concept maps | column kind, null ratio, distinct count, min / median / max and 3 sample rows for any result | CAP-253 |
| Savepoint sub-goals | `SAVEPOINT nexus_subgoal_k` plus a snapshot of caller state (for example SSM state); a failed verifier, error or panic rolls back both | CAP-249 |
| Migration simulator | a proposed migration runs on an in-memory copy, is checked (foreign keys, integrity), and is applied only after a human sign-off bound to the SQL and the exact database image | CAP-256 |
| ACT-R ranking | base-level activation ln(Σ age^-d) blended with BM25, cosine and confidence | CAP-265 |
| Task-graph DAG guard (NexusStore) | a `depends_on` edge that would close a cycle is refused | CAP-268 |
| Session / tenant boundaries | NexusStore sessions and SQLite-NX tenants never see each other's rows | CAP-262 |
| Page codec | AES-256-GCM per SQLite page for an exported database image | CAP-280 with the TPM-sealed key in `nexus_mesh::hwdb` (2026-12-19; ticks after PC check FM-PC-VII-3) |

## 2. How it works

### Part 2 (2026-12-08)

| Part | What it gives | CAP ids |
|---|---|---|
| Latent cursors (`cursor.rs`) | the runtime's `H_state_delta` patch binds to an operator-registered prepared statement (by name or by hidden-state cosine) with typed slots; typed row pages + Concept Map + continuation offset | CAP-241 |
| IVF fragment store (`vecstore.rs`) | `.nxivf` file, 64-byte aligned inverted lists, memory-mapped; a query touches only centroids + probed lists (measured < 2 MB at 100k vectors, recall@10 = 1.0) | CAP-244 |
| Zero-BLOB existence (NexusStore) | covering index `idx_artifacts_exists(id, created_at, ttl)` + cached statement | CAP-248 |
| SQL-injection immunity | hostile FTS5 input never errors; source scan requires a `SECURITY:` note on every format!-built SQL | CAP-250 |
| Dedup + incremental TTL GC | content-addressed Airlock ids, `prune_expired_artifacts_batch` | CAP-251 |
| 4-mode slicing (Airlock) | jsonpath / lines / regex (linear time) / head-tail against independent references | CAP-252 |
| Materialized views + learned indexes (`views.rs`) | views keyed by (query hash, Merkle root of their own sources, ACL), trigger invalidation; an index is created after 8 filter reports | CAP-254 |
| Versioned embedders (`embed.rs`) | hash-trigram fallback, ternary (1.58-bit) MLP micro-embedder from `.nxte`, vectors tagged by model id | CAP-259 |
| Sub-goal scrubber (packer) | `scrub_subgoal_compact`: turns removed, node completed, one <= 25-word summary | CAP-260 |
| Entity resolution (`entity.rs`) | lexical blocking + embedding >= 0.95 + twin AST symbol resolution, alias rows, split | CAP-264 |
| Idle compaction (`maint.rs`) | orphan cleanup, `wal_checkpoint(TRUNCATE)`, `incremental_vacuum`, idle governor | CAP-266 |
| Media index (`media.rs`) | PNG decode (miniz_oxide), MIME + size + 64-bit dHash, Hamming search | CAP-269 |
| DP budgets (`dp.rs`) | Laplace noise from the OS CSPRNG, per-session epsilon ledger that survives reopen; restricted tables hidden from the sandbox | CAP-270 |
| Migrations (`migrate.rs`) | forward-only, checksummed, `VACUUM INTO` backup, downgrade refusal, drift report | CAP-271 |
| L1 hot cache (Airlock `hot_cache.rs`) | ARC cache, entry + byte caps, content-address check, TTL re-check | CAP-272 |
| Log / stack-trace parser (Airlock `log_trace.rs`) | root cause + `lines:a-b` slice in the Concept Map; rustc, cc/MSVC, Python, Java, Rust panic, Go, Node | CAP-273 |
| Git history (`gitidx.rs`) | commits, fixes, regression tests, blame of a symbol's lines; no author data stored | CAP-274 |
| Multi-repo twins (`multitwin.rs`) | read-only mounts under authorized roots, cross-repo symbol search, struct contract check | CAP-275 |
| Watchdog triggers (`watch.rs`) | predicates stored as data, AFTER INSERT triggers, wake on commit only | CAP-276 |
| Zstd dictionary archive (`archive.rs`) | per-tenant 64 KiB dictionary, hash-verified restore (measured 8.8x vs 3.4x plain zstd) | CAP-277 |
| Replay journal (`replay.rs`) | trigger journal, `replay_to(turn)` reproduces the live state digest of every turn | CAP-278 |
| `.nxproject` capsule (`src/capsule.rs`) | session graph + memories + artifacts in one file, secrets scrubbed, hash-verified import | CAP-279 |

Still open in the base range: CAP-255 (federated Postgres/MySQL/DuckDB/Parquet virtual tables: needs client
libraries and live servers), CAP-263 (Arrow/DuckDB co-execution: needs those engines), CAP-280 (keychain/TPM
key sealing: hardware, PC check FM-PC-6).

### Part 3 (2026-12-08): profile qualities (CAP-1246..1322)

Domain VII's 77 extended rows are 10 qualities x 8 topics (row = 1245 + profile, profile = 8 x quality +
topic + 1; the last quality has topics 0..4 only). The checklist table used to list them as CAP-1286..1362; by
content they are CAP-1246..1322 (CAP-1323.. are Domain VIII MCP-NX rows). The topics are: 0 latent cursor,
1 hybrid query, 2 bitemporal ledger, 3 code twin, 4 incremental twin sync, 5 `artifact_exists` (NexusStore),
6 savepoint sub-goals, 7 authorizer sandbox + HMAC seal chain. Each quality is one mechanism in
`sqlite_nx/qualities.rs` (plus `src/conncell.rs`) that every topic runs through:

| Quality | Mechanism | Rows |
|---|---|---|
| q0 binary frames | `encode_frame` / `FrameView`: 64-byte header, one 64-byte descriptor per column, 64-aligned cell table and heap; a parsed view reads cells in place (0 allocations measured), every offset and UTF-8 string checked at parse | CAP-1246..1253 |
| q1 pre-execution gate | the topics' own validators; checked by a whole-database digest (`db_digest`) that stays identical across every refused call | CAP-1254..1261 |
| q2 provenance | `ProvenanceSigner` (Ed25519, key file 0600) signs a SHA-256 lineage digest of input, slice ids and output; `verify_receipt` against a pinned key; receipts stored per tenant in `nx_provenance` | CAP-1262..1269 |
| q3 SLA | `with_sla`: deadline enforced inside SQLite by a progress handler composed with the sandbox step budget, output-size ceiling, exclusive use of the connection while it runs | CAP-1270..1277 |
| q4 rollback / crash recovery | `transition`: one outer SAVEPOINT around any number of store calls (writes nest as savepoints), rolled back on error, refusal or panic; other threads wait. Measured rollback median 6-20 us; a process killed mid-transition reopens at the last commit (4-10 ms) | CAP-1278..1285 |
| q5 telemetry | `nexus_store::telemetry` bus (off until the proxy mounts the db routes): each topic publishes counts only (`db.cursor`, `db.hybrid`, `db.ledger`, `db.twin`, `db.twin_sync`, `db.exists`, `db.subgoal`, `db.sandbox`), 60 Hz per (topic, id) with a trailing-edge flush so a burst's last value always arrives; streamed by `GET /v1/nexus/db/telemetry/stream` (SSE) and paged by `GET /v1/nexus/db/telemetry/recent?after=N` (same event schema and page shape as the runtime's telemetry routes); read by the desktop Live telemetry tab's "Database" source and `nexus-runtime telemetry tail --source db` | CAP-1286..1293 |
| q6 tenant | `RootKey` (0600) -> `ScopeKeys` per (tenant, workspace): `db_tenant()` id used as the SQLite-NX tenant, `scoped_id` for artifact ids, namespaced keys, AES-256-GCM `seal`/`open` with the scope as associated data. Same derivation labels as nexus-runtime `tenancy.rs` | CAP-1294..1301 |
| q7 canary | `CanarySuite`: held-out probes with baseline digests; `guarded` applies a change inside a transition, re-runs the probes and commits only if all match, otherwise rolls back and re-checks | CAP-1302..1309 |
| q8 power budget | `read_headroom_from` / `scale` / `run_scaled`: RAM, thermal and battery headroom -> width factor and concurrency cap (same policy as nexus-runtime `power_budget.rs`) | CAP-1310..1317 |
| q9 divergence | `decompose`, `vector_divergence`, `propagate_pipeline`, `coverage` (same formulas as nexus-runtime `uncertainty.rs`) | CAP-1318..1322 |

Telemetry topics and what each value means (ids are operation names, never data):

| Topic | id | kind | value / total | done |
|---|---|---|---|---|
| `db.cursor` | template name (allow-list mapped) | progress | rows delivered so far | last page |
| `db.hybrid` | `query` | coverage | engines that returned candidates / 3 | yes |
| `db.ledger` | `as_of` | progress | claims in the point-in-time view | yes |
| `db.twin` | `impact` | coverage | size of the impact set | yes |
| `db.twin_sync` | `sync` | progress | files processed / files sent | after the commit only |
| `db.exists` | `lookups` | progress | running count of existence checks | never |
| `db.subgoal` | `subgoal-<k>` | progress | 1 committed, 0 rolled back / 1 | yes |
| `db.sandbox` | `select` | progress | rows returned / row cap | yes |

Why copies of the runtime's power, tenancy and divergence code: nexus-store is a Track 1 crate and must not
depend on nexus-runtime (Track 2). The constants, labels and formulas are identical; change both together.

### Part 4 (2026-12-08): deep grid (CAP-7861..8860)

The encyclopedia's Domain VII deep block is 5 engines x 8 instances x 25 qualities. The five engines run on the
shared deep-grid harness ([`fourth-mode-deep-grid-harness.md`](./fourth-mode-deep-grid-harness.md)) in
[`crates/nexus-proxy/tests/fourth_mode_vii_deep_grid.rs`](../../crates/nexus-proxy/tests/fourth_mode_vii_deep_grid.rs).
Each input byte is one real database operation on the copy's own in-memory database:

| Topic | Engine | Per byte | Copies differ in |
|---|---|---|---|
| 0 | latent cursor | pages the `by_subject` cursor template (subject and offset from the byte); every 4th byte records a sealed claim first | subjects, page size |
| 1 | hybrid co-processor | FTS5 + vector + graph query; every 5th byte adds a document | documents, k |
| 2 | codebase twin | on-save sync of one generated source file, then a reverse-call impact query | file slots |
| 3 | artifact_exists + Airlock slicer | bytes fill a buffer the Airlock archives; zero-BLOB existence check (a never-archived id must say no) and one of the four slice modes | chunk size, token threshold |
| 4 | authorizer sandbox + HMAC seal | sandboxed SELECT; every 3rd byte records a claim, every 8th re-verifies the seal chain | predicates, row cap |

Saved state holds the weights, the recurrent state and the operations that changed the database; loading
rebuilds a fresh database and refuses a twin path outside the copy's slots or slicer payloads that do not
reproduce the saved content-addressed artifact id. 24 of the 25 columns are verified per engine copy (960 ids).
Column 24 (60 Hz telemetry) is checked against the store's own telemetry bus: every database operation of the
run is accounted for in delivered plus coalesced events. Columns 2 (io_uring / IoRing prefetch of the saved state
through the nexus-fm-sys ring arena), 12 (Airlock >250-token interception) and 13 (512-D anchors) use the shared
checks in nexus-runtime `fourth_mode_world_swe_deep.rs`; each output byte is written as one three-letter word so
outputs are text. Column 16 (WebGPU / Vulkan) needs the owner's GPU and their yes (GPU rule): its 40 ids stay open
for the PC pass.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| SQL injection from model text or HTTP bodies | bound parameters everywhere; FTS5 text rebuilt from quoted alphanumeric tokens; only constants, a `u32` and an allow-listed tenant name ever appear in SQL text | CWE-89, ASVS V5.3.4 |
| Model SQL reading other tenants, `sqlite_master`, other files | `sqlite3_set_authorizer`: deny by default, reads only through tenant views, no ATTACH / PRAGMA / writes / transactions / `load_extension`; `VACUUM` rejected before prepare | NIST AC-6, CWE-73 |
| Runaway queries, huge inputs | progress-handler step budget, row caps (10,000), SQL 4 KiB, bodies 1 MiB, k ≤ 100, depth ≤ 5 (graph) / 8 (impact), 5,000 files per sync, 8 MiB HTTP body | CWE-400 |
| Telemetry leaking data or slowing the database | events carry topic, operation id and numbers only (no SQL, claim text, paths, row values; checked in the tests); stream and recent page behind `db_guard` (token, Origin); topic filter allow-listed; at most 64 viewers (503), bounded channels: a slow viewer gets `lagged`, the store never waits; a closed viewer's bridge thread exits within 20 ms and frees its slot | CWE-200, CWE-306, CWE-352, CWE-20, CWE-400 |
| Path traversal through twin paths | relative `.rs` paths, allow-listed characters, no `..`, no drive or absolute paths; the engine never opens these paths | CWE-22 |
| Silent tampering with the ledger file | chained HMAC-SHA256 seals, supersession cross-check | NIST SI-7, AU-10, CWE-345 |
| Bad migrations | dry run on a copy, foreign-key + integrity check, human sign-off pinned to SQL and image hash, savepoint on apply | NIST CM-3, CWE-367 |
| Half-finished multi-step writes | savepoint sub-goals roll back on verifier failure, error or panic | CWE-460 |
| Data at rest (exports) | AES-256-GCM per page via `ring`, CSPRNG nonce per page, header bound as associated data | NIST SC-28, SC-13, CWE-327 |
| Unauthenticated HTTP use | routes off unless `NEXUS_SQLITE_NX=1`; foreign Origin 403; `NEXUS_MANAGEMENT_TOKEN` required when set (constant-time compare); loopback bind | CWE-306, CWE-352, NIST AC-3, CM-7 |
| Leaking internals | fixed error messages; SQLite errors become `database error` (HTTP 500) or a fixed sandbox message (400) | CWE-209 |
| Dependency cycles in task graphs | recursive-CTE reachability check before a `depends_on` insert | CWE-835 |
| Another caller's writes landing inside (and rolled back with) a transition | owner gate taken before the connection mutex; other threads wait until the transition ends; transitions do not nest | CWE-362, NIST SI-7 |
| An SLA deadline silently dropped by the sandbox | one composed progress handler (deadline + step budget); the sandbox restores the deadline-only handler when it finishes | CWE-400 |
| Malformed frames from a peer | magic, sizes, checked offsets, padding and UTF-8 validated before any cell is read; corruption fuzzed in tests | CWE-125, CWE-190, CWE-20 |
| Forged or altered provenance | Ed25519 over a length-prefixed SHA-256 lineage digest; the verifier pins the trusted key | NIST AU-10, SC-13 |
| Cross-tenant reads / moved blobs | per-scope tenant ids and object ids from HMAC-SHA256; AES-256-GCM with the scope as associated data | CWE-639, NIST AC-4, SC-12 |
| Key files readable by others | created new with mode 0600; wrong-size files refused; keys redacted in Debug | CWE-276, CWE-532 |

Writing code to these controls does not make the system STIG- or NIST-certified; that needs a formal assessment.

## 4. How to use it

Live database telemetry (CAP-1286..1293), with the proxy started with `NEXUS_SQLITE_NX=1`:

```bash
# Stream (SSE), only twin syncs and hybrid queries
curl -N -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  "http://127.0.0.1:11435/v1/nexus/db/telemetry/stream?topics=db.twin_sync,db.hybrid"
# Terminal view
nexus-runtime telemetry tail --source db --topics db.twin_sync
```

In the desktop app: Runtime > Live telemetry > Database.

Library (Rust):

```rust
use nexus_store::sqlite_nx::{SqliteNx, ledger::ClaimInput};
// >= 32 bytes of key material from a secrets manager or the environment (never hard-coded).
let key = hex::decode(std::env::var("NEXUS_SQLITE_NX_SEAL_KEY")?)?;
let db = SqliteNx::open("agent.nxdb", &key)?;
let id = db.record_claim("proj", &ClaimInput { subject: "api".into(), predicate: "timeout".into(),
    object: "30s".into(), valid_from: 0, valid_until: None, span: None }, now_ms)?;
let view = db.entity_view("proj", "api", now_ms, now_ms)?;
```

Build with `cargo build -p nexus-store --features sqlite-nx` (the proxy enables the feature itself).

HTTP (proxy, loopback):

```bash
export NEXUS_SQLITE_NX=1                       # switch the routes on
export NEXUS_SQLITE_NX_PATH="$HOME/.nexus/agent.nxdb"   # optional; in-memory when unset
export NEXUS_SQLITE_NX_SEAL_KEY="<64+ hex chars from your secrets manager>"   # optional
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"tenant":"proj","files":[{"path":"src/lib.rs","content":"pub fn a() { b() }\npub fn b() {}"}],"full":true}' \
  http://127.0.0.1:11435/v1/nexus/db/twin/index
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"tenant":"proj","name":"b","depth":3}' http://127.0.0.1:11435/v1/nexus/db/twin/impact
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"tenant":"proj","hybrid":{"text":"timeout","k":5},"sql":"SELECT count(*) FROM docs","entity":{"subject":"api"}}' \
  http://127.0.0.1:11435/v1/nexus/db/query
```

(11435 is the default port of the proxy. Use the port your proxy listens on. The runtime does not serve these routes.)

| Route | Body | Answer |
|---|---|---|
| `POST /v1/nexus/db/ingest` | `tenant`, `now`, `docs[]`, `doc_edges[]`, `claims[]` (with a `key`), `claim_links[]` (by key) | `claim_ids` by key |
| `POST /v1/nexus/db/query` | `tenant`, optional `hybrid` (`text`, `vector`, `seeds`, `depth`, `k`, `valid_at`, `known_at`), `as_of_utc`, `sql` + `params` + `max_rows`, `entity.subject` | `hybrid`, `sql` (rows + concept map), `entity` |
| `POST /v1/nexus/db/twin/index` | `tenant`, `files[]` (`path`, `content`), `full` | parsed / unchanged / removed / failed, Merkle root, µs |
| `POST /v1/nexus/db/twin/query` | `tenant`, `name` | definitions, callers, callees, taint flows |
| `POST /v1/nexus/db/twin/impact` | `tenant`, `name`, `depth` (≤ 8) | names with hop counts, definitions, files |

Environment variables: `NEXUS_SQLITE_NX` (`1`/`on`/`true` to enable), `NEXUS_SQLITE_NX_PATH` (database file),
`NEXUS_SQLITE_NX_SEAL_KEY` (hex, at least 32 bytes; from a secrets manager, never committed),
`NEXUS_MANAGEMENT_TOKEN` (required on every call when set).

### Profile qualities (Rust)

```rust
use nexus_store::sqlite_nx::qualities::*;
// Atomic multi-step change: commits only if every step succeeds.
let out = db.transition(|| { db.record_claim(t, &c1, now)?; db.supersede_claim(t, id, &c2, now) }, |_| true)?;
// Bounded call: interrupted inside SQLite after 200 ms, refused above 1 MiB.
let page = db.with_sla(&Sla { max_ms: 200, max_output_bytes: 1 << 20 }, || db.hybrid_query(t, &q), |r| r.hits.len() * 256)?;
// Per-(tenant, workspace) database tenant id.
let keys = ScopeKeys::derive(&RootKey::load_or_create(path)?, &TenantScope::new("acme", "ws-1")?);
db.put_doc(&keys.db_tenant(), "d1", "body", None, 0, None, now)?;
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| rusqlite (features `bundled`, + `hooks`, `serialize` behind `sqlite-nx`) | 0.43.0 (SQLite 3.54.1) | authorizer, progress handler, serialize/deserialize | workspace pin; RUSTSEC-2026-0459 fixed in this version (see SECURITY-LOG); no new advisories found 2026-12-07 |
| ring | =0.17.14 | HMAC-SHA256 seals, AES-256-GCM pages, CSPRNG | workspace pin, already in tree |
| syn (`full`, `visit`, `parsing`, `printing`) | =2.0.119 | Rust parser for the code twin | already in Cargo.lock; OSV/RustSec: no advisories (checked 2026-12-07) |
| proc-macro2 (`span-locations`) | =1.0.107 | line numbers for twin symbols | already in Cargo.lock; OSV/RustSec: no advisories (checked 2026-12-07) |

| memmap2 | 0.9.12 (workspace) | read-only map of `.nxivf` fragments | already in Cargo.lock; OSV: no advisories (2026-12-08) |
| miniz_oxide | =0.9.1 | zlib inflate for PNG pixels | already in Cargo.lock; OSV: no advisories (2026-12-08) |
| zstd / zstd-safe / zstd-sys | =0.13.6 / 7.4.2 / 2.2.0+zstd.1.6.0 | dictionary archival | **new**; OSV query 2026-12-08: no advisories for these versions |
| rusqlite features `session`, `backup` | 0.43.0 | enabled for the feature set (replay uses triggers; backup via `VACUUM INTO`) | same pin |
| git (binary) | system | history indexing (`gitidx.rs`), run without a shell | operator-installed |

Part 1 added no crates; part 2 added `zstd` (+ `zstd-safe`, `zstd-sys`).

## 6. Limitations and known risks

- Twin: Rust only; name-based call resolution (no type inference), so impact sets are an upper bound; taint is
  intra-function and flow-insensitive (no sanitizer or kill analysis), so it can report flows a sanitizer stops.
  Whole changed files are re-parsed (not only the changed subtree).
- Hybrid query: cosine scans up to 50,000 visible documents per query; the IVF fragment store (CAP-244) is a
  separate file and is not yet wired into the hybrid query. IVF is IVF-Flat (no PQ codes); a fragment file must
  not be truncated while mapped (written to a temp name and renamed for that reason).
- DP noise uses floating-point Laplace sampling (rounded to 1e-6); it is not hardened against the Mironov 2012
  least-significant-bit attack. Use integer-valued aggregates for strict guarantees.
- Watch subscription: one subscriber per engine; events also stay in `nx_watch_events`.
- Media index decodes PNG only (8-bit, non-interlaced, no palette); other formats need a decoded buffer.
- Capsule scrubber is pattern based: unknown secret formats are not caught. Review before sharing.
- Git history needs the `git` binary; subjects are stored, author names and e-mails are not.
- `/v1/nexus/db/query` runs its `hybrid`, `sql` and `entity` parts as three reads, not one transaction.
- Without `NEXUS_SQLITE_NX_SEAL_KEY` the proxy uses a random per-process seal key, so seals written by one process
  do not verify in the next one. Set the key for a persistent database.
- Migration sign-offs live in memory and are lost on restart (on purpose).
- Page codec keys come from the caller. `nexus_mesh::hwdb` (feature `sqlite-nx`, with `tpm` on Windows) seals the database key
  in the TPM 2.0 and writes `<name>.nxpc` + a sealed key blob (`save_state_db` / `open_state_db`); verified only on the PC
  (FM-PC-VII-3). Without `tpm` the key source stays the caller's.
- Speed was measured only for the on-save twin re-index (debug build, cloud container).
- Profile qualities: frames are about 2-4x larger than the JSON for small results (64-byte descriptors); their
  gain is no parse step and no copies, not size. `with_sla` interrupts SQLite work only: Rust-side work between
  statements (for example parsing a 1 MiB file in `twin_on_save`) is bounded by input caps, and a result that
  arrives late is refused. While a transition or SLA call runs, other threads wait for the connection.
  The tenant root key is a 0600 file; sealing it in a TPM / OS key store is FM-PC-6. Telemetry rows
  CAP-1286..1293 are open.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `404 sqlite_nx_off` | start the proxy with `NEXUS_SQLITE_NX=1` |
| `401 unauthorized` | send `Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN` |
| `400 refused by the read-only sandbox` | the SQL is not one SELECT over the tenant views, or uses a function outside the allow-list |
| `400 query stopped: sandbox step budget exceeded` | add a `LIMIT` or a recursion bound |
| `400 no sign-off ...` on apply | the database changed since the simulation, or nobody approved the token; simulate and approve again |
| twin `failed` entries | syntax error in that file; its previous index is kept |

## 8. Test evidence

- Contract tests: [`crates/nexus-store/tests/fourth_mode_cap_contracts.rs`](../../crates/nexus-store/tests/fourth_mode_cap_contracts.rs)
  (14 tests) and `cap539_540_sqlite_nx_db_routes_over_http` in
  [`crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs`](../../crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs).
- Evidence run: `HistoryTest/runs/2026-12-07_220501Z_fourth-mode-caps_dcf920d` (all fourth mode contract tests, 90 passed, 0 failed, cloud
  container, debug build), recorded in [`docs/track2/fourth-mode-cap-evidence.json`](../track2/fourth-mode-cap-evidence.json).
  CAP-247 on-save median printed by a separate `--nocapture` pass: about 4.8 ms (debug build).
- Part 2 tests: [`crates/nexus-store/tests/fourth_mode_vii_more_caps.rs`](../../crates/nexus-store/tests/fourth_mode_vii_more_caps.rs)
  (17 tests), plus CAP-251/252/272/273 in the airlock contract file and CAP-260 in the packer contract file.
  Evidence run: see the newest `HistoryTest/runs/*_fourth-mode-caps_*` folder of 2026-12-08 named in
  `docs/track2/fourth-mode-cap-evidence.json`.
- Part 3 (profile qualities) tests: [`crates/nexus-store/tests/fourth_mode_vii_profiles.rs`](../../crates/nexus-store/tests/fourth_mode_vii_profiles.rs)
  (69 rows + a crash child process). Evidence run: the newest 2026-12-08 `HistoryTest/runs/*_fourth-mode-caps_*`
  folder named in `docs/track2/fourth-mode-cap-evidence.json`.
- Telemetry rows (CAP-1286..1293): [`crates/nexus-proxy/tests/fourth_mode_vii_telemetry.rs`](../../crates/nexus-proxy/tests/fourth_mode_vii_telemetry.rs)
  (8 tests over the real HTTP SSE route; each value checked against a count taken from the test's inputs; the
  page decoded with the runtime CLI's own type), store unit test `burst_is_coalesced_then_flushed`, and the
  desktop endpoint rule in `claude-ui/tests/telemetry.test.ts` plus the Rust parity fixtures. Evidence run: the
  newest 2026-12-08 `HistoryTest/runs/*_fourth-mode-caps_*` folder named in `docs/track2/fourth-mode-cap-evidence.json`.
- Deep grid (CAP-7861..8860, 840 ids): [`crates/nexus-proxy/tests/fourth_mode_vii_deep_grid.rs`](../../crates/nexus-proxy/tests/fourth_mode_vii_deep_grid.rs)
  (120 column tests + a sanity test, 960 ids). Evidence run: as above.
- PC checks: [`docs/qa/single-pc-pass-2026-12.md`](../qa/single-pc-pass-2026-12.md) (FM-PC-4..6, FM-PC-VII-1, FM-PC-VII-2).
