# 2026-11-30_113252Z_proxy_dbfc23b — nexus-proxy tests after the 24 MiB chat body cap

- **Date (UTC) / duration:** 2026-11-30T11:32:52Z / 1.6 s
- **Requested by / task or thread:** Bring all new features into the desktop app
- **Commit / branch / PR:** dbfc23b09861a178aaa1c9422caeb8dfc11ca677 / not recorded
- **Area / components under test:** proxy (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy library and route tests after raising the chat route body cap for vision pictures.

## How it was run

cargo test -p nexus-proxy --release

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 58, failed 0, skipped 0 (tests); exit code 0; duration 1.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dbfc23b09861` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_113252Z_proxy_dbfc23b`
