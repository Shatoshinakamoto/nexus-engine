# 2026-11-23_231524Z_claude-rust_7ceaacf — Tauri end-to-end test of the real window with a fresh install, release build (30 checks)

- **Date (UTC) / duration:** 2026-11-23T23:15:24Z / 68.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The real claude-rust window on Linux through WebKitWebDriver against the real nexus-proxy in mock-upstream mode with the MCP gateway, as before (window, bridge, streamed chat, every view, settings export, native approvals with real key presses, isolation, CSP, navigation and permission rules, WebKit sandbox, single instance, owner-only data, quit by window close and by SIGTERM); and, new, a launch on a fresh data folder whose settings say setupDone false: check 27 'a fresh install opens the setup wizard and starts nothing by itself' (the wizard's heading; after 2 s the proxy and gateway are stopped, their ports closed, and the proxy log says 'Not started automatically: the first-run setup is not finished yet.'), check 28 'skipping the setup saves only that it is done, then starts the proxy and the gateway' (Skip setup, its dialog, Home, both services running, setupDone true and every other setting unchanged), check 29 'closing the window after the setup stops what it started, with no page errors', and check 30, no traffic outside loopback over all launches.

## How it was run

Run as an ordinary user (su claude) under xvfb-run and dbus-run-session: tests/e2e/tauri-smoke.mjs --app target/release/claude-rust --out <folder>. The app gets an allow-listed environment and a fresh temporary home and data folder with claude-desktop.json on free ports; the gateway runs one stdio server, claude-ui/tests/support/mcp-echo-server.mjs. Every proxy variable points at a local canary server.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 27, failed 3, skipped 0 (tests); exit code 1; duration 68.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-tauri-e2e-setup.wRULn4/data/audit.jsonl`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/data/claude-desktop.json`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/data/gateway.log`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/data/proxy.log`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/driver.log`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/results.json`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/01-start.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/02-home.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/03-chat.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/04-models.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/05-tools.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/06-workflows.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/07-memory.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/08-runtime.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/09-activity.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/10-help.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/11-settings.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/21-skip-dialog.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/approval-allow-focused.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/approval-question.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/screens/export-notice.png`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/sockets.json`: result file
- `results/nexus-tauri-e2e-setup.wRULn4/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231524Z_claude-rust_7ceaacf`
