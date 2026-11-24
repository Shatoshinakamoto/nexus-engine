# 2026-11-24_104827Z_proxy_8e1ef6b — nexus-proxy and nexus-p2p-profile tests after the lazy slot fix

- **Date (UTC) / duration:** 2026-11-24T10:48:27Z / 2.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: fixes from the Windows run of phases 7-10
- **Commit / branch / PR:** 8e1ef6b57e4ed4c5d3a3a48f6561725736c4c87b / claude/project-thread-4nhwej
- **Area / components under test:** proxy (unit test)
- **Machine:** cloud container

## What was tested and why

Rerun of 2026-11-24_104741Z_proxy_c7978d3 after the viewer slot is built only once the count was raised.

## How it was run

cargo test --locked -p nexus-proxy -p nexus-p2p-profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 54, failed 0, skipped 0 (tests); exit code 0; duration 2.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-proxy -p nexus-p2p-profile

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_104827Z_proxy_8e1ef6b`
