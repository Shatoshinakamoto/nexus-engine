# 2026-12-26_162609Z_e2e_a8ab248 — End-to-end tiers 1 to 4 after merging main

- **Date (UTC) / duration:** 2026-12-26T16:26:09Z / not recorded
- **Requested by / task or thread:** Build peer sandboxes and tool controls
- **Commit / branch / PR:** a8ab24804f78a48229b05b92f3995e3d5798529a (plus uncommitted changes) / 596
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

All four tiers with release binaries, after the change to contained MCP servers and the merge of main.

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 234, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a8ab24804f78` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tier1.log`: log of the run
- `logs/tier2.log`: log of the run
- `logs/tier3.log`: log of the run
- `logs/tier4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_162609Z_e2e_a8ab248`
