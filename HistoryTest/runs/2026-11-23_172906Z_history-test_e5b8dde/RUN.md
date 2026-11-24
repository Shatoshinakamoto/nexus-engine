# 2026-11-23_172906Z_history-test_e5b8dde — Recorder self-tests with cargo test counting (20 tests)

- **Date (UTC) / duration:** 2026-11-23T17:29:06Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: core crate)
- **Commit / branch / PR:** e5b8dde2092761a8630b4e75b04255a1704e3c77 / not recorded
- **Area / components under test:** history-test (unit test)
- **Machine:** cloud container

## What was tested and why

The test-history recorder's own tests after it learned to read cargo test summaries: count parsing for unittest, Node test runner, cargo test and go test logs, redaction, copy rules, checksums and chain, index, notes and invalid marks.

## How it was run

python3 -I scripts/test_history_test.py (temporary folders only).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout e5b8dde && python3 -I scripts/test_history_test.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_172906Z_history-test_e5b8dde`
