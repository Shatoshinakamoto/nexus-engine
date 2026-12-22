# 2026-12-22_131943Z_bench_9a88a96 — nexus-bench crate tests with evidence lines (NBS-48)

- **Date (UTC) / duration:** 2026-12-22T13:19:43Z / 3.2 s
- **Requested by / task or thread:** thread: Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** 9a88a96e61e6a187e8b600ad040c56c06d26a5a7 / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

All tests of the nexus-bench crate after adding evidence lines (plan row NBS-48, first half; asked by nexus-database row NXDB-73): crates/nexus-bench/src/evidence.rs (9 unit tests: a line is made only from a verified record, every field of the line, the settings hash follows the confirmation rule, the model hash is printed only for the record's own model and bind() refuses another file, a large model is read once for both ids, the reader's refusals, the 4 KiB limit) and tests/evidence_vectors.rs (2 tests that pin the shared vector file crates/nexus-bench/tests/data/evidence-vectors.json to the writer and the reader). Run to show the new module works and nothing else in the crate changed.

## How it was run

cargo test --locked -p nexus-bench in the repository folder, debug profile without debug info (CARGO_PROFILE_DEV_DEBUG=0, CARGO_PROFILE_TEST_DEBUG=0, CARGO_INCREMENTAL=0). No network, no GPU, no model; keys are fixed test seeds.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 130, failed 0, skipped 0 (tests); exit code 0; duration 3.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-bench

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_131943Z_bench_9a88a96`
