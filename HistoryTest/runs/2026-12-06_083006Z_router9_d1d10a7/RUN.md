# 2026-12-06_083006Z_router9_d1d10a7 — nexus-router9 unit tests after the file-cache planner fix

- **Date (UTC) / duration:** 2026-12-06T08:30:06Z / not recorded
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** d1d10a74f2aea3c88bc49c457a7541617e89a7d0 / not recorded
- **Area / components under test:** router9 (unit test)
- **Machine:** cloud container

## What was tested and why

Planner fix for Windows file cache (split_windows_mem, budget use_cache); bridge parity; UI tests.

## How it was run

cargo test -p nexus-router9; clippy -D warnings; claude-rust/core cargo test; claude-ui tsc + npm test.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

router9 30/30, clippy clean, core 213+13, UI 298 pass.

passed 554, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All pass.

## How to reproduce

Run the commands at this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/u2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_083006Z_router9_d1d10a7`
