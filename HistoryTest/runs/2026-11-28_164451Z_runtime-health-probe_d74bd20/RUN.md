# 2026-11-28_164451Z_runtime-health-probe_d74bd20 — cargo test nexus-runtime (supervisor health probe)

- **Date (UTC) / duration:** 2026-11-28T16:44:51Z / 131.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d74bd2037d47f2991a4724d7d74c26ea8953d499 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-health-probe (unit test)
- **Machine:** cloud container

## What was tested and why

Whole nexus-runtime suite with the opt-in supervisor health probe

## How it was run

cargo test --release -p nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 677, failed 0, skipped 5 (tests); exit code 0; duration 131.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_164451Z_runtime-health-probe_d74bd20`
