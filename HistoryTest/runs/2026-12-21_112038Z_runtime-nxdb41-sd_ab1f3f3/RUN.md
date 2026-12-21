# 2026-12-21_112038Z_runtime-nxdb41-sd_ab1f3f3 — PC-NXDB-41-2 and 41-3: SD 2.1 frames and resume from NXDB

- **Date (UTC) / duration:** 2026-12-21T11:20:38Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ab1f3f3eef020e1890aadf9c660405af775c1e0d / not recorded
- **Area / components under test:** runtime-nxdb41-sd (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Video frames from NXDB partitions and resume from stored latents must be byte-identical.

## How it was run

cargo test nxdb41_sd_partitions_real with the two already-passed cases skipped.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

4 frames byte-identical. Resume from step 15 byte-identical: 61.4 s against 204.3 s recompute (30%).

passed 2, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Coordinator queue.

## How to reproduce

Check out commit `ab1f3f3eef02` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nxdb41-23.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_112038Z_runtime-nxdb41-sd_ab1f3f3`
