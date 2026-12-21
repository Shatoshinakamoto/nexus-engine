# 2026-12-21_093553Z_bench_0e0de93 — nexus-bench gate (27 unit tests incl. Hugging Face importer)

- **Date (UTC) / duration:** 2026-12-21T09:35:53Z / 2.3 s
- **Requested by / task or thread:** Plan network benchmark scoring and universal score
- **Commit / branch / PR:** 0e0de93bd6607cd0dbf271f7a2cc2f7c10a4c2f3 / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

fmt, clippy, unit tests, end-to-end CLI scoring

## How it was run

bash scripts/real/nbs_score_check.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 27, failed 0, skipped 0 (tests); exit code 0; duration 2.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_093553Z_bench_0e0de93`
