# 2026-12-21_192433Z_runtime-mirage_e3a94e3 — PC-MRG-1 and PC-MRG-4: NEXUS Mirage beside the official Cactus engine

- **Date (UTC) / duration:** 2026-12-21T19:24:33Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e3a94e3b4294976f3d93391cf236fca41882c32c / not recorded
- **Area / components under test:** runtime-mirage (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

describe --engine both on synth1, gray and COCO 231049.

## How it was run

cactus-compute 4.3.1 in a venv on A:, engine 4.2.2, then compare_native.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Strict matches against the official engine on this PC: synth1 5/6, gray 2/3, COCO 5/9. The pole box differs a lot (IoU 0.08); the engine exposes no intermediate tensors. No outbound connection seen.

passed 12, failed 6, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Official half, approved by the owner.

## How to reproduce

Check out commit `e3a94e3b4294` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg1-official.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_192433Z_runtime-mirage_e3a94e3`
