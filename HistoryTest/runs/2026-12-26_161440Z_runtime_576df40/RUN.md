# 2026-12-26_161440Z_runtime_576df40 — Runtime with keeping items (CSH-51, CSH-52), after merging main

- **Date (UTC) / duration:** 2026-12-26T16:14:40Z / 47.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 576df40696ad3ffc4cff3e58c9861dca5e4db937 / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

runtime library, use routes, outgoing connections, request gate, server, hub, swarm and community labs

## How it was run

cargo test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1855, failed 2, skipped 13 (tests); exit code 101; duration 47.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test --locked -p nexus-runtime --lib --bins and the listed test programs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161440Z_runtime_576df40`
