# 2026-11-23_203100Z_claude-electron_a3e23c3 — Electron smoke test with the bundled MCP gateway (development run before the commit)

- **Date (UTC) / duration:** 2026-11-23T20:31:00Z / 4.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** a3e23c3a063877fbd7042b5ab3a8ae6b458909cd (plus uncommitted changes) / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (e2e test)
- **Machine:** cloud container

## What was tested and why

The headless Electron smoke test with the gateway turned on: the bundled gateway (build/gateway, from scripts/build-gateway-bundle.mjs) must run in a utility process with the dependency-free echo MCP server, answer /health without a token and refuse /v1/tools without one, keep its database owner-only, and stop when the app quits; plus every earlier check. Uncommitted work (PR 4 gateway bundle).

## How it was run

su claude (an ordinary account, so Chromium's sandbox is on) xvfb-run -a node test/electron-smoke.mjs --out <folder>, after npm run build in claude-electron with the root dependencies installed (npm ci --ignore-scripts).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 1, skipped 0 (tests); exit code 1; duration 4.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `a3e23c3a0638` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-smoke-out.Oglr0J/claude-desktop.json`: result file
- `results/nexus-smoke-out.Oglr0J/main-process.log`: result file
- `results/nexus-smoke-out.Oglr0J/netlog.json`: result file
- `results/nexus-smoke-out.Oglr0J/results.json`: result file
- `results/nexus-smoke-out.Oglr0J/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_203100Z_claude-electron_a3e23c3`
