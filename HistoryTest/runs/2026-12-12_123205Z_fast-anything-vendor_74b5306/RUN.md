# 2026-12-12_123205Z_fast-anything-vendor_74b5306 — fast-anything 1.8.2 pinned fork: verify manifest + upstream build and tests (corrected tree)

- **Date (UTC) / duration:** 2026-12-12T12:32:05Z / 65.8 s
- **Requested by / task or thread:** Plan native tools and integrations for NEXUS (NTI-39)
- **Commit / branch / PR:** 74b53065bb15ddcf55c11a6f598d85186b3f50f3 / not recorded
- **Area / components under test:** fast-anything-vendor (build test)
- **Machine:** cloud container

## What was tested and why

Checks the vendored fast-anything fork (third_party/fast-anything, upstream b72f9e1, v1.8.2) is byte-identical to its SHA-256 manifest and that upstream's own cargo build and unit tests pass inside the NEXUS checkout, after restoring upstream .agents/.

## How it was run

python3 -I scripts/vendor/fast_anything_sync.py verify, then test (cargo build --locked; cargo test --locked --no-fail-fast; CARGO_TARGET_DIR=target/fast-anything). Container: Linux x86_64, OpenJDK 21.0.13 (upstream requires Java 22+).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 302, failed 2, skipped 0 (tests); exit code 1; duration 65.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123205Z_fast-anything-vendor_74b5306`
