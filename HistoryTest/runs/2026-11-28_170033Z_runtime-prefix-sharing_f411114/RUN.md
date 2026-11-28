# 2026-11-28_170033Z_runtime-prefix-sharing_f411114 — cargo test nexus-runtime (prefix sharing)

- **Date (UTC) / duration:** 2026-11-28T17:00:33Z / 139.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f41111432156dccf9bb488508bbd1aef42125459 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-prefix-sharing (unit test)
- **Machine:** cloud container

## What was tested and why

Whole nexus-runtime suite with the opt-in prefix cache and Arc-shared KV pages

## How it was run

cargo test --release -p nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 680, failed 0, skipped 5 (tests); exit code 0; duration 139.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_170033Z_runtime-prefix-sharing_f411114`
