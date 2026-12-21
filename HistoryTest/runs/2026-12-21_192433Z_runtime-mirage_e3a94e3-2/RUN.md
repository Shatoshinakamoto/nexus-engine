# 2026-12-21_192433Z_runtime-mirage_e3a94e3-2 — PC-MRG-6 official half: Mirage HTTP route with both engines

- **Date (UTC) / duration:** 2026-12-21T19:24:33Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e3a94e3b4294976f3d93391cf236fca41882c32c / not recorded
- **Area / components under test:** runtime-mirage (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

route_check.sh and one more request that reads the official part.

## How it was run

nexus-runtime at e3a94e3b4 from Git Bash, NEXUS_MIRAGE_OFFICIAL=1.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

route_check 9/9; engine both returned 5 native and 4 official objects plus the official text.

passed 10, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Official half, approved by the owner.

## How to reproduce

Check out commit `e3a94e3b4294` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg6-official.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_192433Z_runtime-mirage_e3a94e3-2`
