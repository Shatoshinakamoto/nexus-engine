# 2026-12-26_141424Z_claude-ui_d6c051d — Desktop: Spending page, app keys and the full project audit

- **Date (UTC) / duration:** 2026-12-26T14:14:24Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d6c051d046372e8986081203d6dfa44a5af2db33 / claude/project-thread-8ifzon
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

9router Spending tab, app keys, save question, audit tool in Quality, program shipping.

## How it was run

claude-ui: typecheck, wording check, npm test. claude-rust-core: cargo test.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-ui 733 pass, 0 fail. claude-rust-core (pass, fail): 731 0.

passed 733, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d6c051d04637` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/core.log`: log of the run
- `logs/ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141424Z_claude-ui_d6c051d`
