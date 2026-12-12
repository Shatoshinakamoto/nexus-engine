# 2026-12-12_165550Z_browser-agent_eb3fdc7 — CAP-306 broker and other MCP-NX caps after the NTI-10 broker changes

- **Date (UTC) / duration:** 2026-12-12T16:55:50Z / 2.6 s
- **Requested by / task or thread:** NTI-10 browser agent (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** eb3fdc7416460e83acafc59493b68cc75993876d / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

Regression check: the existing fourth_mode_mcp_nx_more_caps tests (incl. cap306_browser_dom_broker_ephemeral_profile) after browser.rs gained tabs, the write gate and session-matched event waits.

## How it was run

cargo test -p nexus-proxy --test fourth_mode_mcp_nx_more_caps -j 2; claude-ui node_modules from npm ci --ignore-scripts (cap292/cap320 run node tests). The machine was also running the CPU-bound NTI-3 compression study, which can push the latency-bound WASI test (cap1352_1353) over its p99 bound.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 1, skipped 0 (tests); exit code 101; duration 2.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cd claude-ui && npm ci --ignore-scripts && cd .. && cargo test -p nexus-proxy --test fourth_mode_mcp_nx_more_caps

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_165550Z_browser-agent_eb3fdc7`
