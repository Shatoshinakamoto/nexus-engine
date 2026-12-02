# 2026-12-02_004849Z_runtime-cube_e087356 — RCR-13 part 2 live: serve --max-sessions 4 without NEXUS_BATCHING

- **Date (UTC) / duration:** 2026-12-02T00:48:49Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e08735600b40e0de0011af93cd7efb532036c694 / not recorded
- **Area / components under test:** runtime-cube (manual test)
- **Machine:** cloud container

## What was tested and why

Started nexus-runtime serve --max-sessions 4 with NEXUS_BATCHING unset (as the desktop now launches it), sent 6 concurrent streamed /api/generate requests (120 tokens each) on Qwen2.5 0.5B q8, read /api/ps after they finished.

## How it was run

nexus-runtime serve --models-dir <tmp> --port 11437 --max-sessions 4; 6x curl -H 'Content-Type: application/json' /api/generate; curl /api/ps

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Idle /api/ps: max_running=4, peak_running=4, admitted=6, finished=6, running=0, kv_pages_used=0. All 6 replies done with done_reason=length, eval_count=120. The first /api/ps sample was taken before the model had loaded (empty list) and is kept as is.

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `e08735600b40` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/live2/gen1.out`: result file
- `results/live2/gen2.out`: result file
- `results/live2/gen3.out`: result file
- `results/live2/gen4.out`: result file
- `results/live2/gen5.out`: result file
- `results/live2/gen6.out`: result file
- `results/live2/ps-busy.json`: result file
- `results/live2/ps-idle.json`: result file
- `results/live2/serve.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_004849Z_runtime-cube_e087356`
