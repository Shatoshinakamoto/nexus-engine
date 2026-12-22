# 2026-12-22_154031Z_mcp-gateway_75575ae — Ask me first on read-only tools: gateway, CLI and live proxy check

- **Date (UTC) / duration:** 2026-12-22T15:40:31Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** 75575ae5118210b7865cc3309d723a8e53561b2f / not recorded
- **Area / components under test:** mcp-gateway (integration test)
- **Machine:** cloud container

## What was tested and why

The MCP gateway refused to start when a read-only tool was put on hold ("Ask me first"). This run checks that it now holds such a tool, that a declined read never reaches the tool, and that one yes allows one read through the real proxy.

## How it was run

Real gateway (Node), real nexus-proxy (debug build) and a stdio fixture tool on loopback, plus the unit tests and the repository checks that CI runs.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Gateway 111, CLI 9, runner 6, old desktop 34 tests passed; live check 12 of 12 including readonly_tool_on_hold_needs_one_yes_per_read; Python 302 run (6 skipped); E2E tiers 1 and 2 100 of 100 each.

passed 668, failed 0, skipped 6.

## Failures and analysis

none

## Verdict: pass

every command exited 0

## How to reproduce

npm ci && npm run build && npm test && cargo build -p nexus-proxy && node tests/security/run_gateway_proxy_integration.mjs OUT

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/bridge.log`: log of the run
- `logs/logs/coverage.log`: log of the run
- `logs/logs/fmt.log`: log of the run
- `logs/logs/fourth.log`: log of the run
- `logs/logs/integration/gateway-held-stderr.log`: log of the run
- `logs/logs/integration/gateway-held-stdout.log`: log of the run
- `logs/logs/integration/gateway-proxy-integration.json`: log of the run
- `logs/logs/integration/gateway-stderr.log`: log of the run
- `logs/logs/integration/gateway-stdout.log`: log of the run
- `logs/logs/integration/proxy-held-stderr.log`: log of the run
- `logs/logs/integration/proxy-held-stdout.log`: log of the run
- `logs/logs/integration/proxy-stderr.log`: log of the run
- `logs/logs/integration/proxy-stdout.log`: log of the run
- `logs/logs/js-baseline-runner.log`: log of the run
- `logs/logs/js-mcp-gateway.log`: log of the run
- `logs/logs/js-nexus-cli.log`: log of the run
- `logs/logs/js-nexus-desktop.log`: log of the run
- `logs/logs/markers.log`: log of the run
- `logs/logs/py-unit.log`: log of the run
- `logs/logs/tier1.log`: log of the run
- `logs/logs/tier2.log`: log of the run
- `logs/logs/validate.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gateway-proxy-integration.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_154031Z_mcp-gateway_75575ae`
