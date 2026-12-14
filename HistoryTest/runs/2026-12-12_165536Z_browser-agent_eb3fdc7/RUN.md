# 2026-12-12_165536Z_browser-agent_eb3fdc7 — NTI-10 browser agent unit tests (parser, risk rules, approvals, text caps)

- **Date (UTC) / duration:** 2026-12-12T16:55:36Z / 0.5 s
- **Requested by / task or thread:** NTI-10 browser agent (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** eb3fdc7416460e83acafc59493b68cc75993876d / not recorded
- **Area / components under test:** browser-agent (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests in crates/nexus-proxy/src/mcp_nx/browser_agent.rs: action parsing with prose/fences/aliases and fixed error codes, risk classification, card approver (approve, refuse, replay), loopback-only planner endpoint, prompt labelling, invisible/bidi character removal.

## How it was run

cargo test -p nexus-proxy --lib browser_agent -j 2

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-proxy --lib browser_agent

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_165536Z_browser-agent_eb3fdc7`
