# 2026-11-23_172906Z_claude-rust_e5b8dde — claude-rust core crate unit tests (91 tests)

- **Date (UTC) / duration:** 2026-11-23T17:29:06Z / 9.8 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: core crate)
- **Commit / branch / PR:** e5b8dde2092761a8630b4e75b04255a1704e3c77 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Every module of the claude-rust core crate: the shared rules, the stores (data folder, activity log, settings, key store, keys, vault, service logs), loopback HTTP, approvals, chat streaming, model scan and pulls, catalog search, support bundle, process helpers, supervisor, bridge and app runtime. Hostile inputs throughout: traversal, oversized and deeply nested payloads, forged senders, secrets in replies, reused PIDs, slow disks, locked key stores.

## How it was run

cargo test -p claude-rust-core --lib in claude-rust (rustc 1.97, dependencies from Cargo.lock). Real temporary folders, real child processes (sh) for the process helpers, loopback HTTP servers on 127.0.0.1; the OS key store and the dialog are replaced by in-memory test doubles; supervisor and bridge tests use tokio's paused clock and a fake spawner.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 91, failed 0, skipped 0 (tests); exit code 0; duration 9.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout e5b8dde && cd claude-rust && cargo test -p claude-rust-core --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_172906Z_claude-rust_e5b8dde`
