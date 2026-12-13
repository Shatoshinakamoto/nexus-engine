# 2026-12-13_081419Z_runtime_5aa33f0 — NXDB-39 nexus_nxdb chat context, read-only helper jail and content-gate fit: nexus-runtime unit tests

- **Date (UTC) / duration:** 2026-12-13T08:14:19Z / 1.4 s
- **Requested by / task or thread:** NXDB-39 chat hook (Design the new database LLM architecture)
- **Commit / branch / PR:** 5aa33f0745787974202edd7221a3d7d88a39a2ee / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests for crates/nexus-runtime/src/nxdb_routes.rs (config checks, store folder checks, helper lookup, helper args/caps/timeout, answer checks incl. passage ranges, gate fit with the real ContentGate) and isolation.rs (pre_exec_plan_read_only: the helper cannot open files for writing). Run on main after the merge with origin/main.

## How it was run

cargo test -p nexus-runtime --lib -j 2 -- nxdb_routes isolation (debug build, cloud Linux x86_64).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib -- nxdb_routes isolation

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_081419Z_runtime_5aa33f0`
