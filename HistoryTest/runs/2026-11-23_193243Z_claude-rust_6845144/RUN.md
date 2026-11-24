# 2026-11-23_193243Z_claude-rust_6845144 — Tauri end-to-end test of the real window, release build (26 checks)

- **Date (UTC) / duration:** 2026-11-23T19:32:43Z / 17.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Windows fixes)
- **Commit / branch / PR:** 6845144e0aff5b47d0ec6918891058ef6f2e8ae7 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The real claude-rust window on Linux, driven through WebKitWebDriver against the real nexus-proxy in mock-upstream mode, with 26 checks: the shared interface from tauri://localhost; no Tauri API, Node.js or unfrozen prototypes in the page; the strict CSP header (connect-src 'self' ipc: only) and security headers; WebKit's bubblewrap and seccomp sandbox around the page; the proxy started and reachable through the bridge; a streamed chat reply; every view; the settings export saved owner-only in Downloads without replacing a file; native confirmations answered with real key presses (Return and Escape decline, Tab then Return allows) with the activity log verified; no errors; refused method names, oversized and malformed calls, Tauri commands outside the capability, catalog search under the privacy switch, eval and inline script, network and file access from the page (including http://ipc.localhost), navigation, windows and frames, web permissions; single-instance hand-over; owner-only data; quit by window close and by SIGTERM with the services stopped; the page's own network namespace without automation; no traffic to the canary proxy and no socket or listener outside loopback.

## How it was run

Run as an ordinary user (su claude) under xvfb-run and dbus-run-session; the test gives the app an allow-listed environment (display, session bus, locale, temporary folder) and none of the caller's other variables: tests/e2e/tauri-smoke.mjs starts WebKitWebDriver on 127.0.0.1 with TAURI_WEBVIEW_AUTOMATION=true for this run only; the app gets a fresh temporary home and data folder with a pre-written claude-desktop.json on free ports, and every proxy variable points at a local canary server. Dialogs are answered with xdotool key presses; window close uses tests/e2e/x11_close.py (WM_DELETE_WINDOW). The results folder holds results.json, summary.txt, driver.log, sockets.json, screenshots and the run's data folder (settings, service logs, activity log). (release build: target/release/claude-rust)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 26, failed 0, skipped 0 (tests); exit code 0; duration 17.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6845144e0aff` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-tauri-e2e-release.Ukcjkf/data/audit.jsonl`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/data/claude-desktop.json`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/data/proxy.log`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/driver.log`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/results.json`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/01-start.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/02-home.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/03-chat.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/04-models.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/05-tools.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/06-workflows.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/07-memory.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/08-runtime.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/09-activity.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/10-help.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/11-settings.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/approval-allow-focused.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/approval-question.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/screens/export-notice.png`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/sockets.json`: result file
- `results/nexus-tauri-e2e-release.Ukcjkf/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_193243Z_claude-rust_6845144`
