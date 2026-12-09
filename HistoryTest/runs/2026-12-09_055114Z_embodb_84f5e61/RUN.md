# 2026-12-09_055114Z_embodb_84f5e61 — nexus-embodb + nexus-swarm suites after EMB-14/15 (packs, peer tracking, share.skills topic)

- **Date (UTC) / duration:** 2026-12-09T05:51:14Z / 42.9 s
- **Requested by / task or thread:** thread Design embodied-AI database architectures
- **Commit / branch / PR:** 84f5e61c1939c0d2cd8e58373fbc3541fbf2d718 / not recorded
- **Area / components under test:** embodb (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-embodb full suite (packs incl. no re-sharing of imported states/edges/skills and local-first-try replacing peer counts) and nexus-swarm full suite (new share.skills capability, topic id domain, 64 MiB cap, own switch).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 172, failed 0, skipped 0 (tests); exit code 0; duration 42.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `84f5e61c1939` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_055114Z_embodb_84f5e61`
