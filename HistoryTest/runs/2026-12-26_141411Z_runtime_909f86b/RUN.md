# 2026-12-26_141411Z_runtime_909f86b — Runtime and proxy tests, fmt and clippy

- **Date (UTC) / duration:** 2026-12-26T14:14:11Z / 2333.0 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 909f86b0a1ec19173f836ed5a5f5a83099d53373 / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

Rust job of ci.yml for the changed crate nexus-runtime and its dependant nexus-proxy (UIX-13..15 routes)

## How it was run

debug build without debug info

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4274, failed 14, skipped 136 (tests); exit code 1; duration 2333.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `909f86b0a1ec` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141411Z_runtime_909f86b`
