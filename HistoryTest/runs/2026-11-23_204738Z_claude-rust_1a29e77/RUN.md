# 2026-11-23_204738Z_claude-rust_1a29e77 — Tauri end-to-end test of the real window with the bundled MCP gateway, release build (27 checks)

- **Date (UTC) / duration:** 2026-11-23T20:47:38Z / 19.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The real claude-rust window on Linux through WebKitWebDriver against the real nexus-proxy in mock-upstream mode, as before (window, bridge, streamed chat, every view, settings export, native approvals with real key presses, isolation, CSP, navigation and permission rules, WebKit sandbox, single instance, owner-only data, quit by window close and by SIGTERM, no traffic outside loopback), now with the MCP gateway turned on: new check 'the bundled MCP gateway runs with the system Node.js and answers on loopback' (running and managed with a PID, /health answers as nexus-mcp-gateway, /v1/tools refuses a call without the token, the log shows it listening on 127.0.0.1 with the echo fixture as its one server, the process is Node.js); both quit checks also wait for the gateway's PID to end and its port to close, and pids.json must be empty.

## How it was run

Run as an ordinary user (su claude) under xvfb-run and dbus-run-session: tests/e2e/tauri-smoke.mjs --app target/release/claude-rust --out <folder>. The app gets an allow-listed environment and a fresh temporary home and data folder with claude-desktop.json on free ports; the gateway is enabled with auto-start and one stdio server, claude-ui/tests/support/mcp-echo-server.mjs run with this Node.js, whose one tool fixture:echo is allowed as read-only. Every proxy variable points at a local canary server.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 27, failed 0, skipped 0 (tests); exit code 0; duration 19.7 s.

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
- `logs/driver.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-tauri-e2e-gateway.YQLkWa/data/audit.jsonl`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/data/claude-desktop.json`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/data/gateway.log`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/data/proxy.log`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/driver.log`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/results.json`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/01-start.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/02-home.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/03-chat.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/04-models.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/05-tools.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/06-workflows.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/07-memory.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/08-runtime.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/09-activity.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/10-help.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/11-settings.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/approval-allow-focused.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/approval-question.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/screens/export-notice.png`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/sockets.json`: result file
- `results/nexus-tauri-e2e-gateway.YQLkWa/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_204738Z_claude-rust_1a29e77`
