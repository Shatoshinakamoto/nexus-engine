# 2026-12-01_151246Z_runtime-cube_e7aacc0 — nexus-runtime full suite with RCR-6 undo after merging main

- **Date (UTC) / duration:** 2026-12-01T15:12:46Z / 429.2 s
- **Requested by / task or thread:** RCR-6 undo follow-up
- **Commit / branch / PR:** e7aacc00e7c14b386db4bedda797f015641fc207 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite on the merged tree (main brought NT-08 network training and MPI-12 changes in server.rs).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1067, failed 0, skipped 7 (tests); exit code 0; duration 429.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e7aacc00e7c1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_151246Z_runtime-cube_e7aacc0`
