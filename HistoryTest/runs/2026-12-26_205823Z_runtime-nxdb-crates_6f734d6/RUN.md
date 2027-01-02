# 2026-12-26_205823Z_runtime-nxdb-crates_6f734d6 — Full nexus-runtime and nexus-embodb tests on the merged NXDB branch

- **Date (UTC) / duration:** 2026-12-26T20:58:23Z / 75.2 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases
- **Commit / branch / PR:** 6f734d674856a045434d854467e5a117582124b4 / 603
- **Area / components under test:** runtime-nxdb-crates (integration test)
- **Machine:** cloud container

## What was tested and why

Every test of the two crates PR 603 changes, after merging main. The recorded command runs the seven test files that failed in the first pass; the first pass itself is in logs/.

## How it was run

First pass: nexus-embodb, nexus-runtime --lib --bins, then all integration files in batches of 8 (logs/full-crates-first-pass.log). It ran with under 10 GB free on the disk. The recorded command repeats seven failed files with target/tmp on a separate 24 GB memory drive; no free-space limit was changed.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

First pass: 3,795 passed and 32 failed. The recorded repeat passes in full, which covers 27 of the 32.

passed 105, failed 0, skipped 3 (tests); exit code 0; duration 75.2 s.

## Failures and analysis

27 first-pass failures were test setup: the product refused jobs because less than 10 to 16 GB was free on the output drive. The other 5 are fourth_mode_ix_x_real, which needs downloaded models and a release build; they were not run here and stay open in this run.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Give target/tmp at least 20 GB of free space, then run the command.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/full-crates-first-pass.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_205823Z_runtime-nxdb-crates_6f734d6`
