# 2026-12-21_095937Z_bench_2d7a98f — NBS-2 pack unit + score gate

- **Date (UTC) / duration:** 2026-12-21T09:59:37Z / 6.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2d7a98f9be1f59b2b172c1eb1d1b0ff6cef7bd5c / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-bench fmt, clippy, 38 unit tests (pack format, licence gate, hostile items, sealed split), end-to-end scoring and block gate

## How it was run

bash scripts/real/nbs_score_check.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 38, failed 0, skipped 0 (tests); exit code 0; duration 6.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_095937Z_bench_2d7a98f`
