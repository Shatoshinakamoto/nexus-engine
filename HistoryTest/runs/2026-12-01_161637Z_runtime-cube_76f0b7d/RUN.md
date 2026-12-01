# 2026-12-01_161637Z_runtime-cube_76f0b7d — RCR-13 live /api/ps capture from nexus-runtime serve

- **Date (UTC) / duration:** 2026-12-01T16:16:37Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 76f0b7ddaf8a488e678db5cb145a5bbe1694a968 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-cube (manual test)
- **Machine:** cloud container

## What was tested and why

Started nexus-runtime serve with NEXUS_BATCHING=1 on Qwen2.5 0.5B q8, sent 4 concurrent streamed /api/generate requests (200 tokens), sampled /api/ps 4 times mid-flight and once 30 s after they finished.

## How it was run

NEXUS_BATCHING=1 nexus-runtime serve --models-dir <tmp> --port 11436; curl -H 'Content-Type: application/json' /api/generate x4; curl /api/ps

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Mid-flight: running=4, max_running=8, kv_pages_used 8->12->16->20 of 4096, fragmentation 273->134 permille. Idle: running=0, kv_pages_used=0, kv_tokens_held=0, finished=4, kv_pages_peak=56. A symlinked model was refused with 'resolved model path escapes models_dir' (expected, CWE-59), so a copy was used.

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

See how; the last mid-flight sample is kept as claude-ui/tests/fixtures/runtime-ps-real.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/live/ps-live-1796141711463831170.json`: result file
- `results/live/ps-live-1796141713474178505.json`: result file
- `results/live/ps-live-1796141715486910892.json`: result file
- `results/live/ps-live-1796141717497921507.json`: result file
- `results/live/serve.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_161637Z_runtime-cube_76f0b7d`
