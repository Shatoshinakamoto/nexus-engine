# 2026-12-27_004305Z_proxy_619dc48 — Repairs for five nexus-proxy tests that fail on Windows

- **Date (UTC) / duration:** 2026-12-27T00:43:05Z / not recorded
- **Requested by / task or thread:** Fix false safety claims in NEXUS
- **Commit / branch / PR:** 619dc488dd865690be4d4d3ff8bf3a1318464031 / claude/windows-proxy-tests
- **Area / components under test:** proxy (integration test)
- **Machine:** cloud container

## What was tested and why

The memory probe fallback and the three test changes.

## How it was run

Linux test runs of the two test files and the render helper; Windows cross check without running.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

42 passed. Not run on Windows.

passed 42, failed 0, skipped not counted.

## Failures and analysis

none here; the Windows failures were seen on the PC at c280d4994

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `619dc488dd86` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/winfix.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_004305Z_proxy_619dc48`
