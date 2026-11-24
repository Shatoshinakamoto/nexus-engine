# 2026-11-23_200000Z_gateway-bundle_1a29e77 — Development checks of the MCP gateway bundle work that were not archived when they ran

- **Date (UTC) / duration:** 2026-11-23T20:00:00Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 (plus uncommitted changes) / claude/project-thread-4nhwej
- **Area / components under test:** gateway-bundle (other test)
- **Machine:** cloud container

## What was tested and why

Checks run by hand while the gateway bundle was being written, before the commits, whose output was not kept: development builds of scripts/build-gateway-bundle.mjs into scratch folders and beside the claude-rust debug binary (all printed gateway.js SHA-256 9d127de1...); probes that started the bundle under Node.js 22.23.5 and under Electron 45.4.1 with the echo MCP server (one failed with 'Every allowed MCP tool must have exactly one trusted side-effect policy' until NEXUS_MCP_TOOL_POLICIES was set, then they answered on /health); claude-electron test/supervisor.test.ts (17 of 17) after the utilityProcess PID change; claude-rust cargo test -p claude-rust-core --lib supervisor (12 of 12) after the Node.js gate; two claude-electron type checks (tsc exit 0).

## How it was run

In the cloud container, from the repository, by hand between about 20:00Z and 20:52Z on 2026-11-23.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

As listed in What was tested; no logs were kept, so none of these counts as evidence.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: invalid

Output not kept, so the results cannot be checked. Every one of these checks was repeated and archived at commit 1a29e77 (2026-11-23_204357Z ... 2026-11-23_204801Z-2) or as a development run (2026-11-23_205120Z_gateway-bundle_1a29e77, 2026-11-23_205138Z_claude-electron_1a29e77).

## How to reproduce

Check out commit `1a29e7721d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_200000Z_gateway-bundle_1a29e77`
