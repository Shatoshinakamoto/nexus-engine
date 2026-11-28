# 2026-11-28_154206Z_runtime-spec-real_92cf28b — Real-model speculative decoding equals plain greedy

- **Date (UTC) / duration:** 2026-11-28T15:42:06Z / 80.9 s
- **Requested by / task or thread:** Wire batching, paging and supervisor into serving
- **Commit / branch / PR:** 92cf28bef40f8b1862870c925b90a8acd76406a9 (plus uncommitted changes) / claude/project-thread-n5y0r4
- **Area / components under test:** runtime-spec-real (e2e test)
- **Machine:** cloud container

## What was tested and why

Prompt-lookup speculative on/off identical on SmolLM2-135M and Qwen2.5-0.5B (Q8_0); sharded matvec 1 vs 4 threads identical; drafter must have proposed

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 80.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_154206Z_runtime-spec-real_92cf28b`
