# 2026-11-28_154155Z_w1-real-portability_92cf28b — w1-real-portability

- **Date (UTC) / duration:** 2026-11-28T15:41:55Z / 167.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 92cf28b / not recorded
- **Area / components under test:** w1-real-portability (e2e test)
- **Machine:** cloud container

## What was tested and why

Real runtime suites after the Windows portability changes (.exe lookup, strict mode, portable kill); strict mode with a missing binary fails

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 31, failed 0, skipped 0 (tests); exit code 0; duration 167.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_REAL_REQUIRE=1 python3 -I tests/real/runtime/test_faults_real.py (and server, integrity, gguf, tools)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_154155Z_w1-real-portability_92cf28b`
