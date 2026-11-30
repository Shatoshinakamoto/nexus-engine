# 2026-11-30_101846Z_nxz-transport_3f180c3 — NT-13 checks after merging main (#347, #348)

- **Date (UTC) / duration:** 2026-11-30T10:18:46Z / 170.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3f180c3 / claude/project-thread-ys5ujq
- **Area / components under test:** nxz-transport (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime lib + bins suite, nxz_cli, aggregate_cli, nxu_cli after merging main

## How it was run

cargo test --release -p nexus-runtime --lib --bins; --test nxz_cli/aggregate_cli/nxu_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 727, failed 0, skipped 3 (tests); exit code 0; duration 170.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3f180c3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_101846Z_nxz-transport_3f180c3`
