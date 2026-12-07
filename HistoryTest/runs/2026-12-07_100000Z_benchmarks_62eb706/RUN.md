# 2026-12-07_100000Z_benchmarks_62eb706 — PC-DRV-12: summary of the earlier DRV-12/DRV-16 PC runs (text only)

- **Date (UTC) / duration:** 2026-12-07T10:00:00Z / not recorded
- **Requested by / task or thread:** Archive benchmarks and protect drives
- **Commit / branch / PR:** 62eb706e / not recorded
- **Area / components under test:** benchmarks (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Archive the text summaries of A:\nexus-tests\drv12 (VERDICT, workers1, workers4-ownhandles, drive kinds, calibration)

## How it was run

Read on the PC as text; full collected text stays in A:\nexus-tests\drv-pass\results\drv12-summary.txt; report-a/b.json and plans over 200 KB skipped

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

VERDICT (acfd9f96): 5 wrong slices in the first soaks (27, 95, 5, 37, 115), file matched 10/10; no WHEA/disk events; RAM 2x32 GB + 2x16 GB G.Skill 3200 XMP, Ryzen 9 5900X, non-ECC. workers1: 242 matched / 0 mismatched, 0.24 GiB/s. workers4-ownhandles (a87466f0): 237/5. Drive kind A: and C: solid_state 0.41/0.57 GiB/s, D: rotational 0.10 GiB/s. Calibration: 20 slices 58.3 GB in 85.9 s (0.63 GiB/s).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

owner-requested full PC pass (drive checks)

## How to reproduce

Check out commit `62eb706e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_100000Z_benchmarks_62eb706`
