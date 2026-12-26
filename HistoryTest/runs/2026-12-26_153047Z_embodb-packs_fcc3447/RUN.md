# 2026-12-26_153047Z_embodb-packs_fcc3447 — NXDB-101: pack texts are read from named fields only, and the NXDB-96 merge probe has a command

- **Date (UTC) / duration:** 2026-12-26T15:30:47Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fcc344719a384633c68b3558120b80908aaf37a6 (plus uncommitted changes) / not recorded
- **Area / components under test:** embodb-packs (unit test)
- **Machine:** cloud container

## What was tested and why

The engine's nexus-embodb reads the same pack format as nxdb and the Go reader. serde also reads a struct from a bare JSON list in field order, so one signed pack could mean one thing here and another there (CWE-436). This run checks the crate after every pack parse was moved to the strict reader nxdb::named_json, and the nexus-runtime test of the NXDB-96 merge probe, which now has a command.

## How it was run

cargo test --offline -p nexus-embodb and cargo test --offline -p nexus-runtime --lib merge_probe, Linux cloud container, Rust 1.97.0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-embodb 86 passed, 0 failed, 0 ignored (incl. the new a_segment_written_as_a_bare_list_is_refused). nexus-runtime merge_probe 1 passed. With the fix taken out of pack_v2.rs the new test fails, so the gap was real in this crate too.

passed 87, failed 0, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --offline -p nexus-embodb; cargo test --offline -p nexus-runtime --lib merge_probe

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/eng-embodb-test.log`: log of the run
- `logs/eng-probe-test.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_153047Z_embodb-packs_fcc3447`
