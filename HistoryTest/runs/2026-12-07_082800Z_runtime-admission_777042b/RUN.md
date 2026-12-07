# 2026-12-07_082800Z_runtime-admission_777042b — R9 confirmation: default (shortest-first) vs NEXUS_BATCH_ADMIT=fifo after the preemption fix (Qwen2.5-0.5B)

- **Date (UTC) / duration:** 2026-12-07T08:28:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 777042b5 / not recorded
- **Area / components under test:** runtime-admission (bench test)
- **Machine:** cloud container

## What was tested and why

Same probe as run 080500Z on the default build: unset NEXUS_BATCH_ADMIT (shortest-first) against fifo

## How it was run

python3 -I scripts/real/admission_order_probe.py qwen2.5-0.5b-instruct 4 8 5000, first with NEXUS_BATCH_ADMIT unset, then =fifo (serve --max-sessions 2, release build of 777042b, 4 vCPU)

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Default (shortest-first): short mean 14.6 s, p95 25.5 s, long mean 66.2 s, wall 88.4 s. FIFO: short mean 89.4 s, p95 90.9 s, long mean 65.8 s, wall 90.9 s. The host ran ~18% slower than in run 080500Z (after an environment restart), so compare within this run only.

passed 1, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `777042b5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/adm2/admit2.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_082800Z_runtime-admission_777042b`
