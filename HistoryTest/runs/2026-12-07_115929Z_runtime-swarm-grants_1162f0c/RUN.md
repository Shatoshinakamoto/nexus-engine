# 2026-12-07_115929Z_runtime-swarm-grants_1162f0c — Head-only swarm runs opt-in (grants.own_peering)

- **Date (UTC) / duration:** 2026-12-07T11:59:29Z / 111.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 1162f0cbc5caf595f0e2536074777e5e3c24a563 / claude/project-thread-b9erpn
- **Area / components under test:** runtime-swarm-grants (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-swarm settings tests (own_peering_needs_grants_on_and_an_issuer) and nexus-runtime swarm tests

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 111.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1162f0cbc5ca` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_115929Z_runtime-swarm-grants_1162f0c`
