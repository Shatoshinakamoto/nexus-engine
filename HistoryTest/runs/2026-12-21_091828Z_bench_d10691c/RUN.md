# 2026-12-21_091828Z_bench_d10691c — nexus-bench gate incl. importer unit tests (NBS-1/3/20/21)

- **Date (UTC) / duration:** 2026-12-21T09:18:28Z / 4.3 s
- **Requested by / task or thread:** Plan network benchmark scoring and universal score
- **Commit / branch / PR:** d10691c8d15d56fa81520e5cdbf25aca7e8dec4f / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

fmt, clippy, 26 unit tests (CSV hostile input, importer path refusal, Epoch/LMArena fixtures), end-to-end CLI scoring

## How it was run

bash scripts/real/nbs_score_check.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 26, failed 0, skipped 0 (tests); exit code 0; duration 4.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_091828Z_bench_d10691c`
