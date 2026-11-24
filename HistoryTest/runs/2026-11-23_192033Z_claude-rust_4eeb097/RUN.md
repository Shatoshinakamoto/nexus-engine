# 2026-11-23_192033Z_claude-rust_4eeb097 — Tauri end-to-end test of the real window, release build (26 checks)

- **Date (UTC) / duration:** 2026-11-23T19:20:33Z / 120.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Tauri app)
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The real claude-rust window on Linux, driven through WebKitWebDriver against the real nexus-proxy in mock-upstream mode, with 26 checks: the shared interface from tauri://localhost; no Tauri API, Node.js or unfrozen prototypes in the page; the strict CSP header (connect-src 'self' ipc: only) and security headers; WebKit's bubblewrap and seccomp sandbox around the page; the proxy started and reachable through the bridge; a streamed chat reply; every view; the settings export saved owner-only in Downloads without replacing a file; native confirmations answered with real key presses (Return and Escape decline, Tab then Return allows) with the activity log verified; no errors; refused method names, oversized and malformed calls, Tauri commands outside the capability, catalog search under the privacy switch, eval and inline script, network and file access from the page (including http://ipc.localhost), navigation, windows and frames, web permissions; single-instance hand-over; owner-only data; quit by window close and by SIGTERM with the services stopped; the page's own network namespace without automation; no traffic to the canary proxy and no socket or listener outside loopback.

## How it was run

Run as an ordinary user under xvfb-run and dbus-run-session: tests/e2e/tauri-smoke.mjs starts WebKitWebDriver on 127.0.0.1 with TAURI_WEBVIEW_AUTOMATION=true for this run only; the app gets a fresh temporary home and data folder with a pre-written claude-desktop.json on free ports, and every proxy variable points at a local canary server. Dialogs are answered with xdotool key presses; window close uses tests/e2e/x11_close.py (WM_DELETE_WINDOW). The results folder holds results.json, summary.txt, driver.log, sockets.json, screenshots and the run's data folder (settings, service logs, activity log). (release build: target/release/claude-rust)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 0, skipped 0 (tests); exit code 2; duration 120.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 2.

## How to reproduce

Check out commit `4eeb097aade8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-tauri-e2e-release.2XCD9B/driver.log`: result file
- `results/nexus-tauri-e2e-release.2XCD9B/results.json`: result file
- `results/nexus-tauri-e2e-release.2XCD9B/sockets.json`: result file
- `results/nexus-tauri-e2e-release.2XCD9B/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_192033Z_claude-rust_4eeb097`
