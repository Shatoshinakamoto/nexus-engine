# 2026-11-24_033958Z_claude-rust_14fc234 — Tauri end-to-end test with the new port choice, release build, run 2 of 2 (30 checks)

- **Date (UTC) / duration:** 2026-11-24T03:39:58Z / 23.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The real claude-rust window on Linux through WebKitWebDriver against the real nexus-proxy in mock-upstream mode with the MCP gateway (window, bridge, streamed chat, every view, settings export, native approvals with real key presses, isolation, CSP, navigation and permission rules, WebKit sandbox, single instance, owner-only data, quit by window close and by SIGTERM, and a launch on a fresh data folder: nothing starts before the setup is skipped, then the proxy and the gateway start). This is the rerun of 2026-11-23_231524Z_claude-rust_7ceaacf, where checks 27 to 29 failed because the test had written a port into the settings for the proxy that the kernel then gave to the test's own WebDriver; the app correctly refused to start the proxy on it. The test now takes every port, the WebDriver's too, from 20000 to 29999, bound once to see that it is free, outside the kernel's own range, and never twice in a run. Run twice in a row to show that the result holds.

## How it was run

Run as an ordinary user (su claude) under xvfb-run and dbus-run-session: tests/e2e/tauri-smoke.mjs --app target/release/claude-rust --out <folder>. The app gets an allow-listed environment and a fresh temporary home and data folder with claude-desktop.json; the gateway runs one stdio server, claude-ui/tests/support/mcp-echo-server.mjs. Every proxy variable points at a local canary server.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 30, failed 0, skipped 0 (tests); exit code 0; duration 23.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `14fc2344d6d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-tauri-e2e-fix.r4RfWZ/data/audit.jsonl`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/data/claude-desktop.json`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/data/gateway.log`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/data/proxy.log`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/driver.log`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/results.json`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/01-start.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/02-home.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/03-chat.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/04-models.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/05-tools.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/06-workflows.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/07-memory.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/08-runtime.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/09-activity.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/10-help.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/11-settings.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/20-first-run.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/21-after-skip.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/21-skip-dialog.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/approval-allow-focused.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/approval-question.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/screens/export-notice.png`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/sockets.json`: result file
- `results/nexus-tauri-e2e-fix.r4RfWZ/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_033958Z_claude-rust_14fc234`
