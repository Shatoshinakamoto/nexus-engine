# 2026-12-07_084636Z_claude-rust_d662fbd — claude-rust core tests incl. parity fixtures with the new modelWarm action (LC-43)

- **Date (UTC) / duration:** 2026-12-07T08:46:36Z / 44.2 s
- **Requested by / task or thread:** Find latency improvements (LC-43)
- **Commit / branch / PR:** d662fbd25d97effebc0eef6c97bdeb181db090d2 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The Rust shell's endpoint table must match the TypeScript one after adding modelWarm; fixtures regenerated with claude-rust/parity/generate-fixtures.ts.

## How it was run

cargo test -p claude-rust-core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 343, failed 0, skipped 0 (tests); exit code 0; duration 44.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d662fbd25d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_084636Z_claude-rust_d662fbd`
