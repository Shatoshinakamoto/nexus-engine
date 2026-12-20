# 2026-12-20_205249Z_runtime-nxdb41-sd_9319d80 — NXDB-41: SD 2.x components load from NXDB partitions

- **Date (UTC) / duration:** 2026-12-20T20:52:49Z / 2.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9319d801cc04c051821b2d41f18989e2bb46d23c (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-nxdb41-sd (unit test)
- **Machine:** cloud container

## What was tested and why

Unit test nxdb_partition_component_loads_the_same_bytes (partition picked, same bytes and model hash, cap, flipped byte refused), image_* lib tests, and the PC test nxdb41_sd_partitions_real compiled and skipped without NEXUS_REAL_SD2_DIR (real run = PC-NXDB-41-1)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 65, failed 0, skipped 2 (tests); exit code 0; duration 2.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9319d801cc04` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_205249Z_runtime-nxdb41-sd_9319d80`
