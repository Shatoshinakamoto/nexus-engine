# 2026-11-28_164702Z_runtime-health-probe-real_d74bd20 — Real server: supervisor health probe

- **Date (UTC) / duration:** 2026-11-28T16:47:02Z / 44.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d74bd2037d47f2991a4724d7d74c26ea8953d499 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-health-probe-real (e2e test)
- **Machine:** cloud container

## What was tested and why

Real nexus-runtime server supervising a protocol helper and a silent helper with health probes; plus the real server suite

## How it was run

test_supervisor_real.py and test_server_real.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 44.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_supervisor_real.py; python3 -I tests/real/runtime/test_server_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_164702Z_runtime-health-probe-real_d74bd20`
