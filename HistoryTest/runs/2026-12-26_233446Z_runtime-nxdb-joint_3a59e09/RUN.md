# 2026-12-26_233446Z_runtime-nxdb-joint_3a59e09 — Affected tests on the NXDB branch with main fa822c1b9, before the joint run

- **Date (UTC) / duration:** 2026-12-26T23:34:46Z / 505.0 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases
- **Commit / branch / PR:** 3a59e098cd2fb4f9d2224be11b4fd90831e6ceea / 603
- **Area / components under test:** runtime-nxdb-joint (integration test)
- **Machine:** cloud container

## What was tested and why

All nexus-embodb tests and the runtime library, program and prefix-file, compressed-cache and NXDB HTTP tests, after merging main with #601 and #589.

## How it was run

Debug build without debug info, two build jobs.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1937, failed 0, skipped 11 (tests); exit code 0; duration 505.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3a59e098cd2f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_233446Z_runtime-nxdb-joint_3a59e09`
