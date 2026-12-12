# 2026-12-12_225339Z_approval-desktop_d059cf3 — NTI-86 held-call reader against the real MCP gateway

- **Date (UTC) / duration:** 2026-12-12T22:53:39Z / 1.4 s
- **Requested by / task or thread:** Claude (thread Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** d059cf3c9678ef66501b9222db22bb43821db817 / not recorded
- **Area / components under test:** approval-desktop (integration test)
- **Machine:** cloud container

## What was tested and why

Starts the real packages/mcp-gateway (built from this commit) with the gateway's own stdio fixture server, holds two echo_read calls, saves the gateway's list, runs the desktop parser (ignored Rust test a_list_from_the_real_gateway_parses) on it, then sends approve/decline in the desktop's {id, decision} shape and checks 200/200/404 and the run-once rule.

## How it was run

node scripts/research/nti86_real_gateway_check.mjs --out DIR; gateway deps installed with npm ci --ignore-scripts --workspace packages/mcp-gateway, built with tsc -p packages/mcp-gateway/tsconfig.json

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

npm ci --ignore-scripts --no-audit --workspace packages/mcp-gateway && (cd packages/mcp-gateway && ../../node_modules/.bin/tsc -p tsconfig.json) && node scripts/research/nti86_real_gateway_check.mjs --out /tmp/nti86

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/real2/approvals.json`: other evidence
- `artifacts/real2/result.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_225339Z_approval-desktop_d059cf3`
