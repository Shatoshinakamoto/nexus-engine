# 2026-12-21_095159Z_bench_fdd0cce — NBS-25 Markdown results block gate

- **Date (UTC) / duration:** 2026-12-21T09:51:59Z / 2.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fdd0cceb460f2ccd0bdbb6329d1b97f9d231e206 / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-bench fmt, clippy, 32 unit tests, end-to-end CLI scoring run, and the new block command: escaped Markdown section, README marker fill, no overwrite, missing markers and unknown model refused

## How it was run

bash scripts/real/nbs_score_check.sh from the repository root

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 32, failed 0, skipped 0 (tests); exit code 0; duration 2.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/real/nbs_score_check.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_095159Z_bench_fdd0cce`
