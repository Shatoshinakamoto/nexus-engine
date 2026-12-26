# 2026-12-26_142219Z_claude-rust_cd9490f — Agent path locks and task budgets (SHP-1, SHP-14)

- **Date (UTC) / duration:** 2026-12-26T14:22:19Z / 157.8 s
- **Requested by / task or thread:** SHP-1 and SHP-14 engine half
- **Commit / branch / PR:** cd9490f9bbc8af317634d11b7b58e193e913d078 / claude/shp-eng-guards
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Path locks between agents and budgets for agent work: hostile paths and ids, forged holders, oversized claims, a deadlock attempt, a killed process, and several real processes that claim and spend at the same time.

## How it was run

Whole claude-rust-core crate with clippy, the new program test guard_rails_cli (real nexus and nexus-develop processes against a fake model server on this computer), the existing work loop end-to-end script, and the UI type check, string check and unit tests. No GPU, no real model, Linux only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1527, failed 0, skipped 23; exit code 0; duration 157.8 s.

## Failures and analysis

None. Windows and macOS were not tested.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts below in command.txt, from the repository root after npm --prefix claude-ui ci --ignore-scripts

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/guards-check.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142219Z_claude-rust_cd9490f`
