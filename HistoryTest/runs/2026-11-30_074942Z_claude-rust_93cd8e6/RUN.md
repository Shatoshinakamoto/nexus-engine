# 2026-11-30_074942Z_claude-rust_93cd8e6 — claude-rust-core cargo test (new runtime actions + parity fixtures)

- **Date (UTC) / duration:** 2026-11-30T07:49:42Z / 5.4 s
- **Requested by / task or thread:** thread: Add new sweep modes to sliced runtime
- **Commit / branch / PR:** 93cd8e622877fc067ba0623799a02d01e7b19724 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Desktop shell core tests: endpoint table, sensitive actions, approval text and regenerated parity fixtures for sweepRun, retrievalSettingsGet/Set, retrievalResolve.

## How it was run

cargo test -p claude-rust-core in claude-rust/ after regenerating claude-rust/parity/fixtures.json.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 176, failed 0, skipped 0 (tests); exit code 0; duration 5.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `93cd8e622877` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_074942Z_claude-rust_93cd8e6`
