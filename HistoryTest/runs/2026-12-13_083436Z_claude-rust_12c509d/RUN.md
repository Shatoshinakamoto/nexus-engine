# 2026-12-13_083436Z_claude-rust_12c509d — NXDB-39b: nxdb window actions in claude-rust-core: lib tests + TypeScript parity

- **Date (UTC) / duration:** 2026-12-13T08:34:36Z / 50.4 s
- **Requested by / task or thread:** NXDB-39b desktop card (Design the new database LLM architecture)
- **Commit / branch / PR:** 12c509d3e205d858ffc8bccd0186f0545b2aefd7 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core lib tests (575, incl. new endpoints::tests::nxdb_bodies_keep_only_the_documented_keys and the bridge test that every sensitive runtime action, now incl. nxdbConfigSet, asks natively and sends nothing when declined) and the parity test (13) against the regenerated claude-rust/parity/fixtures.json (1,650 new cases for the nxdb actions and NXDB bodies; no existing answer changed).

## How it was run

CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=<repo>/target cargo test -p claude-rust-core -j 2 --lib --test parity (shared target dir to save cloud disk).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 588, failed 0, skipped 5 (tests); exit code 0; duration 50.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib --test parity

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_083436Z_claude-rust_12c509d`
