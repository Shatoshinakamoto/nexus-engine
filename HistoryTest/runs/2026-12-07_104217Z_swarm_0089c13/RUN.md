# 2026-12-07_104217Z_swarm_0089c13 — Post-merge check of the peer swarm on main

- **Date (UTC) / duration:** 2026-12-07T10:42:17Z / 500.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0089c137521f3e62d66028f257af36ab3dd536b9 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Owner asked to confirm new changes merged cleanly: swarm crate, runtime swarm unit tests, stage and profile labs on main 0089c137.

## How it was run

Cloud container, release build, loopback QUIC, synthetic models.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 119, failed 0, skipped 0 (tests); exit code 0; duration 500.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_104217Z_swarm_0089c13`
