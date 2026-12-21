# 2026-12-21_093626Z_bench_0e0de93 — Real Epoch AI + LMArena + Hugging Face import, verify, score (NBS-21)

- **Date (UTC) / duration:** 2026-12-21T09:36:26Z / 330.0 s
- **Requested by / task or thread:** Plan network benchmark scoring and universal score
- **Commit / branch / PR:** 0e0de93bd6607cd0dbf271f7a2cc2f7c10a4c2f3 / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

Live download, import into signed records, verify all with --require-pq, score; I3 never scored

## How it was run

bash scripts/real/nbs_import_real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 330.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/real/nbs_import_real.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_093626Z_bench_0e0de93`
