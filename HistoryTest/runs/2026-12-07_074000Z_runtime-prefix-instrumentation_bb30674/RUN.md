# 2026-12-07_074000Z_runtime-prefix-instrumentation_bb30674 — AR-20 patch A: cold duplicate prefix fills in an 8-request burst (Qwen2.5-0.5B)

- **Date (UTC) / duration:** 2026-12-07T07:40:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bb30674a / not recorded
- **Area / components under test:** runtime-prefix-instrumentation (bench test)
- **Machine:** cloud container

## What was tested and why

Counts cold same-key overlaps, duplicate prefix fills and time-to-ready when 8 chat requests sharing an ~880-token system prompt arrive together (cold) versus one first (warm)

## How it was run

python3 -I scripts/real/prefix_flight_probe.py qwen2.5-0.5b-instruct 8 3000 (serve --max-sessions 8, NEXUS_PREFIX_CACHE=16, f16 compile, 4 vCPU)

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Cold burst: 7 of 8 requests duplicated the 864-token prefix (6,048 duplicate tokens), all finished at 72.7 s and 70.9 s. Warm (one first): 9.9 s. The second warm row (17.7 s) overlapped a cargo check on the same CPU and is not used.

passed 1, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `bb30674a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/fl1/flight1.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_074000Z_runtime-prefix-instrumentation_bb30674`
