# 2026-11-28_154008Z_runtime-paged-greedy_92cf28b — Real-model HF greedy parity with paged KV

- **Date (UTC) / duration:** 2026-11-28T15:40:08Z / 118.0 s
- **Requested by / task or thread:** Wire batching, paging and supervisor into serving
- **Commit / branch / PR:** 92cf28bef40f8b1862870c925b90a8acd76406a9 (plus uncommitted changes) / claude/project-thread-n5y0r4
- **Area / components under test:** runtime-paged-greedy (e2e test)
- **Machine:** cloud container

## What was tested and why

SmolLM2-135M and Qwen2.5-0.5B greedy and chat parity with HF reference; KV is paged by default now

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 1 (tests); exit code 0; duration 118.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `92cf28bef40f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_154008Z_runtime-paged-greedy_92cf28b`
