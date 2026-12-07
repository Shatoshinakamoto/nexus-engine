# 2026-12-07_080500Z_runtime-admission_6d02d02 — R9 A/B: FIFO vs shortest-prompt-first admission, 4 long + 8 short requests (Qwen2.5-0.5B)

- **Date (UTC) / duration:** 2026-12-07T08:05:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6d02d023 / not recorded
- **Area / components under test:** runtime-admission (bench test)
- **Machine:** cloud container

## What was tested and why

Latency of short requests queued behind long prompts with 2 running slots, FIFO admission against shortest-first (opt-in at this commit)

## How it was run

NEXUS_BATCH_ADMIT=fifo|shortest alternated twice: python3 -I scripts/real/admission_order_probe.py qwen2.5-0.5b-instruct 4 8 5000 (serve --max-sessions 2, f16 compile, 4 vCPU, release build)

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Short requests mean 73.2/77.6 s (FIFO) -> 11.5/11.3 s (shortest), p95 74.7/79.2 -> 20.8/19.7 s. Long requests mean 53.6/55.3 -> 55.1/55.0 s. Total wall 74.7/79.2 -> 73.8/75.4 s. 0 refused.

passed 1, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `6d02d023` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/adm1/admit.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_080500Z_runtime-admission_6d02d02`
