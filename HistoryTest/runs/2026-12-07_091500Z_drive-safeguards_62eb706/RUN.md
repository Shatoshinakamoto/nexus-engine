# 2026-12-07_091500Z_drive-safeguards_62eb706 — PC-DRV-13/8/16: 671B slice-run 4 workers x 2 sweeps, auto-throttle, drive temperature, recheck

- **Date (UTC) / duration:** 2026-12-07T09:15:00Z / not recorded
- **Requested by / task or thread:** Archive benchmarks and protect drives
- **Commit / branch / PR:** 62eb706e / not recorded
- **Area / components under test:** drive-safeguards (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Long sliced read with DRV-13 auto-throttle and DRV-8 temperature, plus the new DRV-16 re-read of disagreeing ranges

## How it was run

nexus-ollama slice-run --workers 4 --sweeps 2 --drive-health --auto-throttle --out/--metrics-out in A:\nexus-tests\drv-pass\results; 09:15-10:53 PC local

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Sweeps 459.8 s @0.82 GiB/s and 5244.0 s @0.072 GiB/s. matched 117, mismatched 4 (slices 13 blk.7 s0, 55 blk.28 s0, 75 blk.38 s0, 89 blk.45 s1; each tool re-read and an outside hash equal the file). Auto-throttle stayed at 80 %, 0 cycles. Storage guard: 40 slowdown events, 105 of 177 windows slow, 683 -> 9.8 MiB/s; long ~12 s stalls at ~11 MB/s between 25-250 MB/s bursts. Drive 40-45 C over 59 readings, 0 heat pauses. Lowest free RAM 35.2 GiB, budget never exceeded. bytes_read 808849768448, peak_ram 40528814080.

passed 117, failed 4, skipped not counted.

## Failures and analysis

Exit 1 (4 wrong reads, file fine; RAM lead). Tool defect: with 2 sweeps the recheck tied 1-1 and labelled all 4 changed instead of transient (metrics determinism_transient 0); fixed in the cloud the same day. Unexplained: sweep-1 speed collapse (not heat, no other A: load) - drive firmware/SLC cache or memory pressure.

## Verdict: fail

owner-requested full PC pass (drive checks)

## How to reproduce

Check out commit `62eb706e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_091500Z_drive-safeguards_62eb706`
