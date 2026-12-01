# 2026-12-01_095357Z_runtime-cube_8cbbcb2 — RCR-5 part 2 + RCR-15 after rebase on main (MPI-4 merged)

- **Date (UTC) / duration:** 2026-12-01T09:53:57Z / 369.1 s
- **Requested by / task or thread:** Claude (project thread)
- **Commit / branch / PR:** 8cbbcb21511dba8e79541952c5b2560de0ed6fee / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite after rebasing on main, including the new direct-load slicing test

## How it was run

cargo test --release -p nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1011, failed 0, skipped 6 (tests); exit code 0; duration 369.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_095357Z_runtime-cube_8cbbcb2`
