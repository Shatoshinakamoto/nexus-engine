# 2026-12-13_013651Z_browser-agent_acd3787 — NTI-77 route memory: unit tests in browser_memory.rs and browser_agent.rs

- **Date (UTC) / duration:** 2026-12-13T01:36:51Z / 1.1 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** acd378701d0a52cfbeb20993e5fe8cafb6cb493c (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the route memory (hashed app ids, nothing readable stored, replay by hash, refusal of submits/purchases/downloads/ambiguous elements, route planning and task goals across reopen, hostile folders and files) and the existing browser_agent unit tests after the run-loop change.

## How it was run

cargo test -p nexus-proxy --lib mcp_nx::browser_ (debug, no debug info).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test -p nexus-proxy --lib mcp_nx::browser_

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_013651Z_browser-agent_acd3787`
