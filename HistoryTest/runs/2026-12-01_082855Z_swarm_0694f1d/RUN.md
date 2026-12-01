# 2026-12-01_082855Z_swarm_0694f1d — SWM-8 slice exchange: multi-peer, liar caught, resume, server refusals

- **Date (UTC) / duration:** 2026-12-01T08:28:55Z / 6.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 0694f1d2cc1c9ba5ec7c8e549407ada6fb3b174c / claude/project-thread-u4polm
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-swarm unit tests (request codec, answer codec, slice-to-file mapping with checked arithmetic, safe names) and the exchange lab over real loopback swarm sessions: a 4 MiB two-file model completes from a full and a half seeder with byte-identical files and both peers used; a peer that corrupts chunks is banned and its slices refetched; a forged manifest is refused; a download stops at half, reopens with progress kept and fetches only the missing half; the server refuses zero/oversize/out-of-bounds chunks, slices it lacks, unknown swarms and garbage, says busy under the upload cap, and denies once seeding is switched off; bad names, duplicate names and the disk cap are refused. Plus all earlier swarm tests and clippy.

## How it was run

cargo test in the cloud container (loopback only)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 0, skipped 0 (tests); exit code 0; duration 6.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_082855Z_swarm_0694f1d`
