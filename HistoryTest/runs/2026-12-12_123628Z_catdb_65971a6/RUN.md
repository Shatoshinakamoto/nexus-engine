# 2026-12-12_123628Z_catdb_65971a6 — LRN-7 live smoke: real lessons summarized by Qwen2.5-Coder-1.5B and Qwen2.5-0.5B (Q8 GGUF) on the native NEXUS runtime

- **Date (UTC) / duration:** 2026-12-12T12:36:28Z / 3.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 65971a64543e21f475e1aa49cd060dcaed192523 (plus uncommitted changes) / not recorded
- **Area / components under test:** catdb (eval test)
- **Machine:** cloud container

## What was tested and why

lessons summarize end to end on real data: HistoryTest import -> verified lessons -> local model via nexus-runtime /v1/chat/completions -> grounding check -> stored model summaries; counts and side-by-side

## How it was run

nexus-runtime serve (release, CPU) on 127.0.0.1:11499 with qwen2.5-coder-1.5b-instruct-q8_0.gguf and qwen2.5-0.5b-instruct-q8_0.gguf (fetched with scripts/real/fetch_models.py, pinned digests); bash /tmp/lrn7run.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 3.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf qwen2.5-coder-1.5b-instruct-gguf; nexus-runtime serve --models-dir <dir with hard links> --port 11499; bash lrn7run.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123628Z_catdb_65971a6`
