# 2026-11-24_085734Z_proxy_1164bd8 — nexus-proxy and nexus-runtime tests with version on /health and graceful shutdown

- **Date (UTC) / duration:** 2026-11-24T08:57:34Z / 3.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 6 backend ideas 12, 14, 59, 60
- **Commit / branch / PR:** 1164bd86796f36bc53d9c036b5b4a330b89e9808 / claude/project-thread-4nhwej
- **Area / components under test:** proxy (unit test)
- **Machine:** cloud container

## What was tested and why

All tests of nexus-proxy and nexus-runtime, including the new graceful_shutdown.rs of each (real binary on a free loopback port: /health names the crate version; SIGTERM ends it with exit status 0) and the proxy health unit test (exactly five keys, nothing about the setup).

## How it was run

cargo test -p nexus-proxy -p nexus-runtime in the repository root.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 132, failed 0, skipped 3 (tests); exit code 0; duration 3.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-proxy -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_085734Z_proxy_1164bd8`
