# 2026-12-22_164103Z_bench_1a699c7 — Unit tests: escalation in decide, model pick, decision options, the comparison script (NBS-48, NXDB-74)

- **Date (UTC) / duration:** 2026-12-22T16:41:03Z / 2.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1a699c7ca21aaadd560100f97b87be9ec1d565b4 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

The rules behind nexus-runtime decide --escalate-below: which answers are unsure, which second model may be chosen, the options that are refused, one shared range check with the pick route, and compare_escalation.py (its chances are checked against trying every possibility).

## How it was run

cargo test --locked for the library tests of decide_escalate, bench_pick and decision, all tests of the nexus-runtime program, and tests/test_compare_escalation.py. Debug build, CPU only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 2.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1a699c7ca21a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/units.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_164103Z_bench_1a699c7`
