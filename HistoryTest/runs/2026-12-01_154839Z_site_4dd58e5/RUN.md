# 2026-12-01_154839Z_site_4dd58e5 — Example scripts (stream_chat.py, inject.sh) against a real NEXUS runtime

- **Date (UTC) / duration:** 2026-12-01T15:48:39Z / 6.4 s
- **Requested by / task or thread:** Rebuild the public NEXUS website
- **Commit / branch / PR:** 4dd58e5d20ab602905ed5b6882ffa31873ca018d / claude/project-thread-b7tykl
- **Area / components under test:** site (integration test)
- **Machine:** cloud container

## What was tested and why

site/examples/scripts/stream_chat.py streams a real answer; inject.sh opens an injectable stream and injects after 3 s; both refuse non-loopback addresses and bad arguments with exit code 2.

## How it was run

Runtime as in the example-app run (release build, Qwen2.5 0.5B q4_k_m GGUF, direct loading, 127.0.0.1:11436); then bash site/tools/test-scripts.sh from the repository root.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 6.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash site/tools/test-scripts.sh with a runtime running

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_154839Z_site_4dd58e5`
