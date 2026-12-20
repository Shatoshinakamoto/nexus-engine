# Federated virtual tables and Arrow/DuckDB analytics (`nexus-federation`)

Fourth-mode Domain VII, **CAP-255** (read-only federated virtual tables) and **CAP-263** (zero-copy Arrow / DuckDB
analytics over Airlock artifacts and `.nxdataset`). Opt-in crate `crates/nexus-federation`; nothing depends on it, so a
default build never compiles DuckDB. Added 2026-12-08.

## 1. Overview
A model that wants numbers from a database, a Parquet file or a git history normally needs a custom script per engine,
and it is poor at exact group-bys, joins and standard deviations over big tables. This crate gives it:

- **CAP-255:** named, operator-defined *mounts* (Postgres, MySQL/MariaDB, a DuckDB file, a Parquet file, a git log).
  The model sends SQL to a mount by name; the rows come back as bounded JSON and pass through the Airlock interceptor
  (small answers pass through, big ones are archived losslessly with a concept map).
- **CAP-263:** tabular Airlock artifacts (`art_<hash12>`: CSV, JSON, JSONL, Arrow IPC) and `.nxdataset` JSONL files are
  tables of an embedded, sealed DuckDB. `run_sql_trap` answers a `<COMPUTE_TRAP sql>` with exact aggregates.

## 2. How it works
```mermaid
flowchart LR
  M[model SQL] --> G{gate}
  G -->|DuckDB AST| D[sealed DuckDB]
  G -->|lexical + READ ONLY| P[Postgres / MySQL]
  A[artifact bytes / Arrow IPC / .nxdataset] --> D
  D --> R[bounded JSON rows]
  P --> R
  R --> AL[Airlock intercept] --> C[model context, fenced as untrusted]
```
- `analytics.rs`: `AnalyticsBuilder` (build phase: load Parquet/CSV/JSON files, Arrow batches, git log rows) then
  `seal()` (external access off, configuration locked) gives `Analytics` that only runs gated SELECTs.
- `gate.rs`: DuckDB parses the SQL itself (`json_serialize_sql`), the AST is walked (see section 3).
- `sources.rs`: Postgres and MySQL adapters. `federation.rs`: mounts, policy, audit, Airlock hand-off.
  `artifacts.rs`: artifact/Arrow/.nxdataset tables, `run_sql_trap`.
- Arrow record batches (Arrow IPC artifacts, git rows) are handed to DuckDB's Arrow scan as batches, not as text.
  CSV/JSON artifacts are written to a private 0700 temp dir and read by DuckDB's own readers (removed on drop).

## 3. How it is secure
| Threat | Control | Standard |
|---|---|---|
| Model SQL writes, attaches, reads files, calls table functions | AST gate: one SELECT, no table functions, only mounted tables (CTE names excepted), function deny-list; engine sealed (`enable_external_access=false`, `lock_configuration=true`) | CWE-89, CWE-73, ASVS V5.3, NIST SI-10 |
| Postgres/MySQL write through a SELECT-looking query | lexical gate (one statement, no comments, deny words), `BEGIN READ ONLY`, prepared single statement, server timeout, least-privilege role (operator) | CWE-89, NIST AC-6 |
| Path escape (`..`, symlink) for Parquet / DuckDB / git / .nxdataset | canonicalise, must be under an operator-allowed root | CWE-22, CWE-59 |
| Runaway queries | row cap (+1 to flag truncation), input byte cap, DuckDB memory/thread cap, watchdog interrupt at timeout, Postgres `statement_timeout` | CWE-400, NIST SC-5 |
| Credentials leak | passwords only from environment variables named by the mount; errors never echo them; audit stores a SHA-256 of the SQL, never SQL or rows | CWE-522, CWE-209, CWE-532 |
| Cleartext database traffic | only loopback hosts and unix sockets; remote hosts are refused (no TLS connector built) | CWE-319 |
| Prompt injection from rows | results are fenced as `<untrusted_data>` and flagged `untrusted` | OWASP LLM01 |
| Alias capture (a result column named like the wrapper) | per-query random wrapper alias | CWE-89 |
| Default exposure | `Federation` is disabled unless `NEXUS_FEDERATION=1` (or `new(true, ..)`); unknown mounts denied; every call audited | NIST CM-7, AC-3, AU-2 |

## 4. How to use it
```rust
let mut fed = Federation::from_env(Limits::default(), vec!["/data/allowed".into()]); // NEXUS_FEDERATION=1
fed.add_mount("sales", Mount::Parquet("/data/allowed/sales.parquet".into()))?;
fed.add_mount("pg", Mount::Postgres(PgMount { host: "127.0.0.1".into(), port: 5432, user: "ro".into(),
    dbname: "app".into(), password_env: Some("APP_RO_PASSWORD".into()) }))?;
let out = fed.query("sales", "SELECT region, sum(qty*price) FROM sales GROUP BY region", &Airlock::new(), &store)?;
println!("{}", out.context_text());
// CAP-263
let r = nexus_federation::artifacts::analyze(&store, &["art_0123456789ab...".into()], None,
    "SELECT grp, avg(val), stddev_pop(val) FROM art_0123456789ab GROUP BY grp", now_ms, Limits::default(), &roots)?;
```
Parquet and git mounts are one table named like the mount (`sales`, `history`: hash, author, date, subject).
Use a **read-only database role**; the gate is not a substitute for it.

## 5. Dependencies (OSV live lookup 2026-12-08, crates.io: no advisories)
`duckdb` / `libduckdb-sys` =1.20001.0 (bundled DuckDB C++ engine; the crate lookup does not cover the C++ library, watch DuckDB release notes),
`arrow` =60.2.0 (IPC only), `postgres` =0.19.15, `mysql` =28.0.4 (+ `mysql_common` 0.37.3), `flate2` =1.1.11
(backend selection only). Verify: `cargo audit` / `osv-scanner --lockfile Cargo.lock`. A cold build compiles DuckDB (~8 min on 4 cores).

## 6. Limitations and known risks
- Remote Postgres/MySQL hosts are refused until a TLS connector with certificate verification is added (`TODO(security)`).
- The lexical gate rejects some harmless queries (a string containing `update`, any `;`). Fail closed on purpose.
- Query results are JSON through DuckDB `to_json`/Postgres `row_to_json`; very wide decimals arrive as numbers or strings per engine.
- `run_sql_trap` is a library call: the runtime token loop does not call it (Track 2 must not depend on `nexus-store`).
- "Zero-copy" holds for Arrow IPC inputs (record batches go to DuckDB's Arrow scan without a text round trip); CSV/JSON are parsed by DuckDB.
- Unix only (private temp dir, 0700/0600 modes).

## 7. Troubleshooting
- `federation is disabled`: set `NEXUS_FEDERATION=1`. `file is outside the allowed roots`: pass the directory in `roots`.
- Server tests fail with "not found": set `NEXUS_FED_PG_BIN` (Postgres 16 or newer `bin`; CI picks the newest under `/usr/lib/postgresql`) and `NEXUS_FED_MARIADB_DIR` (unpacked
  `mariadb-11.4.x-linux-systemd-x86_64`, sha256 of 11.4.14: `6fa13ea11d07a53ae4795c8c3736dc5aa99c2ef22ece754cff07363dc1faba0d`).
  As root the Postgres tests use `runuser -u postgres`.

## 8. Test evidence
`cargo test -p nexus-federation --test fourth_mode_federation` (8 tests, real DuckDB, Postgres 16+, MariaDB 11.4, git; verified 2026-12-20 on ubuntu:26.04 as an ordinary user with Postgres 18).
Archived run: see the `HistoryTest/runs/*_fourth-mode-caps_*` folder named in `docs/CHANGELOG.md` (2026-12-08, federation entry).
