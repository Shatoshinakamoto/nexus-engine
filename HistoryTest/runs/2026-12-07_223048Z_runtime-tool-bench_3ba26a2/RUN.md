# 2026-12-07_223048Z_runtime-tool-bench_3ba26a2 — runtime-tool-bench

- **Date (UTC) / duration:** 2026-12-07T22:30:48Z / 351.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3ba26a2a68b14c607b581a9c204fb8655b336b93 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-tool-bench (bench test)
- **Machine:** cloud container

## What was tested and why

NRT-6 fixed tool task set (5 tasks: 4 tool calls incl. 3 full call->result->answer loops, 1 no-tool) per model family, native runtime over HTTP, temperature 0

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 351.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3ba26a2a68b1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/tool_bench.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_223048Z_runtime-tool-bench_3ba26a2`
