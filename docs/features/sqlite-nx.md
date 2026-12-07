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
| Page codec | AES-256-GCM per SQLite page for an exported database image | none (CAP-280 also promises OS keychain / TPM key sealing, not built) |

The CAP-1286..1322 expansions ("desktop UI telemetry stream", "hardware key isolation", "canary self-healing",
"power-budget scaling", "cross-slice uncertainty") are **not** ticked: those parts are not built. CAP-1323..1362,
listed under Domain VII in the checklist table, are MCP-NX tool items (Domain VIII content in the encyclopedia) and
are out of this engine's scope.

## 2. How it works

```mermaid
flowchart LR
  subgraph SQLite-NX file
    C[nx_claims + nx_claim_edges<br/>bitemporal, HMAC chain]
    S[nx_sources<br/>pinned bytes]
    D[nx_docs + nx_docs_fts + nx_doc_edges<br/>bitemporal docs]
    T[nx_twin_files / ast / symbols / calls / taint]
  end
  API[/v1/nexus/db/*/] --> Q[hybrid_query: one read tx<br/>BM25 -> cosine -> CTE walk -> RRF]
  API --> SB[sandboxed_select<br/>authorizer + step budget]
  API --> TW[twin_sync / twin_query / twin_impact]
  Q --> D
  SB --> V[temp views per tenant] --> C & D & T
  TW --> T
  C --> S
```

- **Bitemporal rows.** `nx_claims` has `valid_from/valid_until` and `recorded_at/superseded_at` (open end =
  `i64::MAX`). `supersede_claim` closes the old row's transaction time and inserts the replacement plus a
  `supersedes` edge, in one `IMMEDIATE` transaction. `claims_as_of(subject, predicate, valid_at, known_at)` is the
  point-in-time query.
- **Seal chain.** Each claim row stores `HMAC-SHA256(key, len-prefixed fields || prev_seal)`. `verify_chain`
  re-computes every seal, checks the chain links and checks that every closed row has a matching `supersedes` edge.
- **Hybrid query.** A `DEFERRED` transaction is opened; the first SELECT pins the WAL snapshot; BM25, cosine and the
  recursive CTE all read that snapshot. Each engine keeps up to 200 candidates; RRF uses k = 60.
- **Twin.** `syn::parse_file` gives a real Rust AST. Calls inside `println!` / `format!` / `vec!` are found by parsing
  macro arguments as expressions. Taint is a per-function "may" analysis: sources `env::var`, `env::args`,
  `io::stdin`, `read_line` into `&mut x`; sinks `Command::new`, `.arg`, `fs::write`, `File::open`, `.execute`,
  `.query` and similar (lists in `twin.rs`). Unchanged files (same SHA-256) are skipped; the Merkle root is over
  sorted `(path, sha256)` leaves with domain-separated hashing.
- **Sandbox.** Tenant views (`claims`, `claim_edges`, `docs`, `doc_edges`, `files`, `symbols`, `calls`, `taint`)
  are created as TEMP views, then the authorizer allows only SELECT, reads through those views, an allow-list of pure
  functions and recursive CTEs. A progress handler stops a statement after about 20 million VM steps.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| SQL injection from model text or HTTP bodies | bound parameters everywhere; FTS5 text rebuilt from quoted alphanumeric tokens; only constants, a `u32` and an allow-listed tenant name ever appear in SQL text | CWE-89, ASVS V5.3.4 |
| Model SQL reading other tenants, `sqlite_master`, other files | `sqlite3_set_authorizer`: deny by default, reads only through tenant views, no ATTACH / PRAGMA / writes / transactions / `load_extension`; `VACUUM` rejected before prepare | NIST AC-6, CWE-73 |
| Runaway queries, huge inputs | progress-handler step budget, row caps (10,000), SQL 4 KiB, bodies 1 MiB, k ≤ 100, depth ≤ 5 (graph) / 8 (impact), 5,000 files per sync, 8 MiB HTTP body | CWE-400 |
| Path traversal through twin paths | relative `.rs` paths, allow-listed characters, no `..`, no drive or absolute paths; the engine never opens these paths | CWE-22 |
| Silent tampering with the ledger file | chained HMAC-SHA256 seals, supersession cross-check | NIST SI-7, AU-10, CWE-345 |
| Bad migrations | dry run on a copy, foreign-key + integrity check, human sign-off pinned to SQL and image hash, savepoint on apply | NIST CM-3, CWE-367 |
| Half-finished multi-step writes | savepoint sub-goals roll back on verifier failure, error or panic | CWE-460 |
| Data at rest (exports) | AES-256-GCM per page via `ring`, CSPRNG nonce per page, header bound as associated data | NIST SC-28, SC-13, CWE-327 |
| Unauthenticated HTTP use | routes off unless `NEXUS_SQLITE_NX=1`; foreign Origin 403; `NEXUS_MANAGEMENT_TOKEN` required when set (constant-time compare); loopback bind | CWE-306, CWE-352, NIST AC-3, CM-7 |
| Leaking internals | fixed error messages; SQLite errors become `database error` (HTTP 500) or a fixed sandbox message (400) | CWE-209 |
| Dependency cycles in task graphs | recursive-CTE reachability check before a `depends_on` insert | CWE-835 |

Writing code to these controls does not make the system STIG- or NIST-certified; that needs a formal assessment.

## 4. How to use it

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
  http://127.0.0.1:11434/v1/nexus/db/twin/index
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"tenant":"proj","name":"b","depth":3}' http://127.0.0.1:11434/v1/nexus/db/twin/impact
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"tenant":"proj","hybrid":{"text":"timeout","k":5},"sql":"SELECT count(*) FROM docs","entity":{"subject":"api"}}' \
  http://127.0.0.1:11434/v1/nexus/db/query
```

(Use the port your proxy listens on.)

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

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| rusqlite (features `bundled`, + `hooks`, `serialize` behind `sqlite-nx`) | 0.43.0 (SQLite 3.54.1) | authorizer, progress handler, serialize/deserialize | workspace pin; RUSTSEC-2026-0459 fixed in this version (see SECURITY-LOG); no new advisories found 2026-12-07 |
| ring | =0.17.14 | HMAC-SHA256 seals, AES-256-GCM pages, CSPRNG | workspace pin, already in tree |
| syn (`full`, `visit`, `parsing`, `printing`) | =2.0.119 | Rust parser for the code twin | already in Cargo.lock; OSV/RustSec: no advisories (checked 2026-12-07) |
| proc-macro2 (`span-locations`) | =1.0.107 | line numbers for twin symbols | already in Cargo.lock; OSV/RustSec: no advisories (checked 2026-12-07) |

No new crates were added to Cargo.lock.

## 6. Limitations and known risks

- Twin: Rust only; name-based call resolution (no type inference), so impact sets are an upper bound; taint is
  intra-function and flow-insensitive (no sanitizer or kill analysis), so it can report flows a sanitizer stops.
  Whole changed files are re-parsed (not only the changed subtree).
- Hybrid query: cosine scans up to 50,000 visible documents per query (no ANN index yet, CAP-244 not built).
- `/v1/nexus/db/query` runs its `hybrid`, `sql` and `entity` parts as three reads, not one transaction.
- Without `NEXUS_SQLITE_NX_SEAL_KEY` the proxy uses a random per-process seal key, so seals written by one process
  do not verify in the next one. Set the key for a persistent database.
- Migration sign-offs live in memory and are lost on restart (on purpose).
- Page codec keys come from the caller; OS keychain / TPM sealing (CAP-280) is a PC check, not built.
- Speed was measured only for the on-save twin re-index (debug build, cloud container).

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
- PC checks: [`docs/qa/single-pc-pass-2026-12.md`](../qa/single-pc-pass-2026-12.md) (FM-PC-4..6).
