# 2026-11-28_153818Z_runtime-paged-spec_92cf28b — nexus-runtime + ternary-kernels cargo suites with paged KV and speculative sessions

- **Date (UTC) / duration:** 2026-11-28T15:38:18Z / 109.9 s
- **Requested by / task or thread:** Wire batching, paging and supervisor into serving
- **Commit / branch / PR:** 92cf28bef40f8b1862870c925b90a8acd76406a9 (plus uncommitted changes) / claude/project-thread-n5y0r4
- **Area / components under test:** runtime-paged-spec (unit test)
- **Machine:** cloud container

## What was tested and why

Cargo suites after paged KV cache, stepwise GenSession and greedy prompt-lookup speculative decoding

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 628, failed 0, skipped 5 (tests); exit code 0; duration 109.9 s.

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
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_153818Z_runtime-paged-spec_92cf28b`
