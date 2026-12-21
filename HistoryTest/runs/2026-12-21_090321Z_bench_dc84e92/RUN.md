# 2026-12-21_090321Z_bench_dc84e92 — nexus-bench gate: fmt, clippy, unit tests, end-to-end CLI scoring (NBS-1/3/20)

- **Date (UTC) / duration:** 2026-12-21T09:03:21Z / 4.3 s
- **Requested by / task or thread:** Plan network benchmark scoring and universal score
- **Commit / branch / PR:** dc84e921536f2669f904ab15fcb568a55bd46449 / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

New crate nexus-bench: registry, signed result/import records, scorer. Checks the plan's worked examples, signatures, tamper refusal, N2 reproduction, vendor discrepancy flag, I3 exclusion, determinism.

## How it was run

bash scripts/real/nbs_score_check.sh from the repo root (debug build, no network)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 4.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_090321Z_bench_dc84e92`
