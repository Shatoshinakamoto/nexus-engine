# 2026-12-01_075715Z_swarm_b3b8878 — SWM-5 swarm settings, consent, kill switch, routes and CLI

- **Date (UTC) / duration:** 2026-12-01T07:57:15Z / 3.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** b3b887846db6ee092d40d7b8af6e7f36135f6c46 / claude/project-thread-u4polm
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-swarm unit tests (settings rules, consent, scope, kill switch), the swarm_api change rules, the management-route predicate, and two end-to-end tests: the real serve binary (off by default, 401 without token, 422 without consent, unknown keys refused, on with consent, kill saved off, no paths in views) and the swarm CLI (enable needs --accept, bad values refused, identity stable with mode 0600, kill saved off). Clippy on the touched crates.

## How it was run

cargo test in the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 47, failed 0, skipped 0 (tests); exit code 0; duration 3.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm && cargo test -p nexus-runtime --lib -- swarm_api test_management_request_predicate_scope && cargo test -p nexus-runtime --test swarm_routes

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_075715Z_swarm_b3b8878`
