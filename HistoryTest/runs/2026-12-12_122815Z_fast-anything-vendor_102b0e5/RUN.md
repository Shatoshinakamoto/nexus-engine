# 2026-12-12_122815Z_fast-anything-vendor_102b0e5 — NTI-39: vendored fast-anything builds and its own tests run

- **Date (UTC) / duration:** 2026-12-12T12:28:15Z / 79.6 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS
- **Commit / branch / PR:** 102b0e599c2a766d315d03de5f249ddd7cf1637b / not recorded
- **Area / components under test:** fast-anything-vendor (build test)
- **Machine:** cloud container

## What was tested and why

Checks that the vendored fork of fast-anything (third_party/fast-anything, upstream b72f9e1, v1.8.2) matches its pin manifest, builds with its own Cargo.lock, and passes its own test suite in this cloud container.

## How it was run

python3 -I scripts/vendor/fast_anything_sync.py verify; then test (cargo build --locked; cargo test --locked --no-fail-fast, CARGO_TARGET_DIR=target/fast-anything). Toolchain rustc 1.97.0; Java/Node/Python/Go present.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 301, failed 3, skipped 0 (tests); exit code 1; duration 79.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

python3 -I scripts/vendor/fast_anything_sync.py verify && python3 -I scripts/vendor/fast_anything_sync.py test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_122815Z_fast-anything-vendor_102b0e5`
