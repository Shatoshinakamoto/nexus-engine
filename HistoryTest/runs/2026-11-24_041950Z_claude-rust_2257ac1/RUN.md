# 2026-11-24_041950Z_claude-rust_2257ac1 — Tauri end-to-end test at the PR 4c commit, release build, run 2 of 2 (30 checks)

- **Date (UTC) / duration:** 2026-11-24T04:19:50Z / 22.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The real claude-rust window on Linux through WebKitWebDriver against the real nexus-proxy in mock-upstream mode with the MCP gateway (window, bridge, streamed chat, every view, settings export, native approvals with real key presses, isolation, CSP, navigation and permission rules, WebKit sandbox, single instance, owner-only data, quit by window close and by SIGTERM, and a launch on a fresh data folder). Unchanged in what it checks; run twice in a row against the build with paged confirmations.

## How it was run

Run as an ordinary user (su claude) under xvfb-run and dbus-run-session: tests/e2e/tauri-smoke.mjs --app target/release/claude-rust --out <folder>. The app gets an allow-listed environment and a fresh temporary home and data folder with claude-desktop.json; the gateway runs one stdio server, claude-ui/tests/support/mcp-echo-server.mjs. Every proxy variable points at a local canary server.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 30, failed 0, skipped 0 (tests); exit code 0; duration 22.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2257ac13401b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-tauri-e2e-4c.2RpQYX/data/audit.jsonl`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/data/claude-desktop.json`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/data/gateway.log`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/data/proxy.log`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/driver.log`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/results.json`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/01-start.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/02-home.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/03-chat.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/04-models.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/05-tools.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/06-workflows.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/07-memory.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/08-runtime.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/09-activity.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/10-help.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/11-settings.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/20-first-run.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/21-after-skip.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/21-skip-dialog.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/approval-allow-focused.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/approval-question.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/screens/export-notice.png`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/sockets.json`: result file
- `results/nexus-tauri-e2e-4c.2RpQYX/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041950Z_claude-rust_2257ac1`
