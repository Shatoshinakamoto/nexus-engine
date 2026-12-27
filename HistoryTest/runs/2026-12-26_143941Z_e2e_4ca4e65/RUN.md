# 2026-12-26_143941Z_e2e_4ca4e65 — End-to-end tiers 1 to 4 with release binaries

- **Date (UTC) / duration:** 2026-12-26T14:39:41Z / not recorded
- **Requested by / task or thread:** Build peer sandboxes and tool controls
- **Commit / branch / PR:** 4ca4e65489bc142ff481b0dd064d5f90eccb6d49 / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

All four tiers after the contained MCP servers change.

## How it was run

Release build of nexus-runtime, nexus-proxy, nexus-ollama, nexus-ternary-kernels and nexus-ir; one run_e2e.py --tier N each, side by side, own scratch folder.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 234, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `4ca4e65489bc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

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
- `results/tier1.json`: result file
- `results/tier2.json`: result file
- `results/tier3.json`: result file
- `results/tier4.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143941Z_e2e_4ca4e65`
