# 2026-11-24_104741Z_proxy_c7978d3 — nexus-proxy and nexus-p2p-profile tests with the compare-and-swap slot helper

- **Date (UTC) / duration:** 2026-11-24T10:47:41Z / 4.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: fixes from the Windows run of phases 7-10
- **Commit / branch / PR:** c7978d3fe813c4516db645d464cfae5dad60396e / claude/project-thread-4nhwej
- **Area / components under test:** proxy (unit test)
- **Machine:** cloud container

## What was tested and why

Unit and integration tests of the two crates after fetch_update was replaced, including the new racing-threads test and the Unix graceful-shutdown, profile and event tests.

## How it was run

cargo test --locked -p nexus-proxy -p nexus-p2p-profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 50, failed 1, skipped 0 (tests); exit code 101; duration 4.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test --locked -p nexus-proxy -p nexus-p2p-profile

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_104741Z_proxy_c7978d3`
