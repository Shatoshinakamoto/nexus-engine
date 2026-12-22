# 2026-12-22_114213Z_desktop_0e140fd — Desktop Score on this computer card: helpers, bridge path, Rust parity (NBS-47)

- **Date (UTC) / duration:** 2026-12-22T11:42:13Z / 62.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0e140fdbc59329cf2555aab01ebe914b5637475b (plus uncommitted changes) / not recorded
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui tests (650, with the new bench-pick tests: form limits, only listed query keys, answer cleaning, refusal sentences), TypeScript type check, the generated parity fixtures are current, and the claude-rust core tests, which compare the Rust endpoint table with the TypeScript one for every action including benchPick.

## How it was run

npm test and tsc in claude-ui, generate-fixtures --check, cargo test in claude-rust/core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 647, failed 0, skipped 3 (tests); exit code 0; duration 62.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0e140fdbc593` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_114213Z_desktop_0e140fd`
