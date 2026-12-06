# 2026-12-05_202418Z_dp-ledger_5b18531 — DP ledger: bin tests, UI unit suite, parity

- **Date (UTC) / duration:** 2026-12-05T20:24:18Z / 214.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5b18531 / main
- **Area / components under test:** dp-ledger (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime bin tests, claude-ui unit suite, claude-rust core tests, parity fixtures check

## How it was run

cargo test --release -p nexus-runtime --bins; npm test; cargo test core; generate-fixtures --check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 256, failed 0, skipped 0 (tests); exit code 0; duration 214.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5b18531` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_202418Z_dp-ledger_5b18531`
