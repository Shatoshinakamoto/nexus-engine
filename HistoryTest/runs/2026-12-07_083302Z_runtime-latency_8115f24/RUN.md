# 2026-12-07_083302Z_runtime-latency_8115f24 — LC-21 huge pages and LC-22 load prefetch: cloud check (no change)

- **Date (UTC) / duration:** 2026-12-07T08:33:02Z / not recorded
- **Requested by / task or thread:** Find latency improvements (LC-21, LC-22)
- **Commit / branch / PR:** 8115f2441d117221f27d54b1801c79920a1c7d86 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Check whether huge pages for weight buffers (LC-21) or prefetching the model file at load (LC-22) would cut latency, before writing code.

## How it was run

LC-22: drop the page cache, time load + one decode run cold, after a sequential read, and warm. LC-21: switch transparent huge pages from madvise to always (system-wide, restored after) and A/B decode on a transcoded (anonymous-memory) model, 3 interleaved rounds.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

LC-22: cold costs 0.5-1.2 s over warm on a 676 MB file, but the virtual disk keeps a host cache (a sequential read after dropping caches took 0.35 s in round 2), so the cloud box cannot show what a real drive does. LC-21: always vs madvise within noise (23.4 vs 23.3, 27.7 vs 28.9, 30.5 vs 28.7 tok/s); the kernel did not even form huge pages (AnonHugePages 0 kB). Same tokens throughout.

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No change: LC-21 dropped (no gain); LC-22 moved to the PC pass (needs a real drive, and must respect the drive-safety read guards).

## How to reproduce

Check out commit `8115f2441d11` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lc2122.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_083302Z_runtime-latency_8115f24`
