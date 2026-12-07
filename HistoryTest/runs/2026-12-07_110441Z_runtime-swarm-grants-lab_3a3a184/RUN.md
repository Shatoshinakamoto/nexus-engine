# 2026-12-07_110441Z_runtime-swarm-grants-lab_3a3a184 — Swarm grant layer counts: lab + profile routes + lib

- **Date (UTC) / duration:** 2026-12-07T11:04:41Z / 1.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 3a3a1841883e440bfdf7e5dd8790f9ca1e996ee4 / claude/project-thread-hkmdqq
- **Area / components under test:** runtime-swarm-grants-lab (integration test)
- **Machine:** cloud container

## What was tested and why

manifest_layers equals the engine layer count; grant lab and p2p profile routes still pass

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3a3a1841883e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_110441Z_runtime-swarm-grants-lab_3a3a184`
