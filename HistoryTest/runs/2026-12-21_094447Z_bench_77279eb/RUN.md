# 2026-12-21_094447Z_bench_77279eb — nexus-bench gate after name-key joining, rerun after rustfmt (28 unit tests)

- **Date (UTC) / duration:** 2026-12-21T09:44:47Z / 4.2 s
- **Requested by / task or thread:** Plan network benchmark scoring and universal score
- **Commit / branch / PR:** 77279ebeb4d35e50b5a4f8f22e2198c3e3724246 / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

fmt, clippy, unit tests incl. name keys, end-to-end CLI scoring; rerun of 2026-12-21_094439Z (failed on fmt only)

## How it was run

bash scripts/real/nbs_score_check.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 28, failed 0, skipped 0 (tests); exit code 0; duration 4.2 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_094447Z_bench_77279eb`
