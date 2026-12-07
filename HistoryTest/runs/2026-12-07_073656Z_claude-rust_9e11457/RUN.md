# 2026-12-07_073656Z_claude-rust_9e11457 — DEV-12 credit comparison: core lib tests

- **Date (UTC) / duration:** 2026-12-07T07:36:56Z / 30.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9e114576ea2157e2fe40d23a58596eea305712a3 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core lib tests incl. credit_match (winnowing, robots, URL allow-list) and the bridge creditCompare test (uncommitted tree on 9e114576)

## How it was run

cargo test -p claude-rust-core --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 319, failed 0, skipped 0 (tests); exit code 0; duration 30.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9e114576ea21` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073656Z_claude-rust_9e11457`
