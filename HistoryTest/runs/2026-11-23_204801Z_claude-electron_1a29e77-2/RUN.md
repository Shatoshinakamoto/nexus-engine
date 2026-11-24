# 2026-11-23_204801Z_claude-electron_1a29e77-2 — Electron smoke test with the bundled MCP gateway (20 checks)

- **Date (UTC) / duration:** 2026-11-23T20:48:01Z / 4.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (e2e test)
- **Machine:** cloud container

## What was tested and why

The headless Electron smoke test of the built app with the gateway turned on: check 6 'the bundled MCP gateway runs in a utility process and answers on loopback' (running and managed with a PID, /health answers as nexus-mcp-gateway, /v1/tools refuses a call without the token, the log shows the echo fixture), gateway_state.db and gateway.log owner-only, and the quit check also waits for the gateway's PID to end and its port to close; plus the earlier checks of the window, bridge, CSP, isolation and quit.

## How it was run

Run as an ordinary user (su claude): env -u NODE_OPTIONS xvfb-run -a node test/electron-smoke.mjs --out <folder> in claude-electron, after the build above. The gateway runs claude-ui/tests/support/mcp-echo-server.mjs with this Node.js.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 4.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1a29e7721d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-smoke-out.39IssI/claude-desktop.json`: result file
- `results/nexus-smoke-out.39IssI/main-process.log`: result file
- `results/nexus-smoke-out.39IssI/netlog.json`: result file
- `results/nexus-smoke-out.39IssI/results.json`: result file
- `results/nexus-smoke-out.39IssI/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_204801Z_claude-electron_1a29e77-2`
