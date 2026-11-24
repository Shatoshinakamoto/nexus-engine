# 2026-11-24_071621Z_claude-rust_0ab305a — Installed deb in a real window with the bundled gateway and no Node.js on the app's PATH

- **Date (UTC) / duration:** 2026-11-24T07:16:21Z / 29.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: universal app step N2, final name and bundle id
- **Commit / branch / PR:** 0ab305a4b7a5c83b3c45bda5c1ef2e39174f7bc9 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The deb above installed with apt; tauri-smoke.mjs --bundled-gateway: the app's PATH holds only the services folder, /usr/bin and /bin (no Node.js there), and the gateway must run as /usr/lib/NEXUS Desktop/gateway/nexus-gateway and answer /health, plus the other 29 checks; the program is now /usr/bin/nexus-desktop and the data folder dev.nexusengine.nexus-desktop.

## How it was run

apt-get install --reinstall <deb> as root, then as an ordinary user: xvfb-run dbus-run-session node tests/e2e/tauri-smoke.mjs --app /usr/bin/nexus-desktop --resources '/usr/lib/NEXUS Desktop' --bundled-gateway.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 30, failed 0, skipped 0 (tests); exit code 0; duration 29.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

sudo apt-get install ./nexus-desktop_0.1.0_amd64.deb && xvfb-run -a dbus-run-session -- node claude-rust/tests/e2e/tauri-smoke.mjs --app /usr/bin/nexus-desktop --resources '/usr/lib/NEXUS Desktop' --bundled-gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/e2e/data/audit.jsonl`: result file
- `results/e2e/data/claude-desktop.json`: result file
- `results/e2e/data/gateway.log`: result file
- `results/e2e/data/proxy.log`: result file
- `results/e2e/driver.log`: result file
- `results/e2e/results.json`: result file
- `results/e2e/screens/01-start.png`: result file
- `results/e2e/screens/02-home.png`: result file
- `results/e2e/screens/03-chat.png`: result file
- `results/e2e/screens/04-models.png`: result file
- `results/e2e/screens/05-tools.png`: result file
- `results/e2e/screens/06-workflows.png`: result file
- `results/e2e/screens/07-memory.png`: result file
- `results/e2e/screens/08-runtime.png`: result file
- `results/e2e/screens/09-activity.png`: result file
- `results/e2e/screens/10-help.png`: result file
- `results/e2e/screens/11-settings.png`: result file
- `results/e2e/screens/20-first-run.png`: result file
- `results/e2e/screens/21-after-skip.png`: result file
- `results/e2e/screens/21-skip-dialog.png`: result file
- `results/e2e/screens/approval-allow-focused.png`: result file
- `results/e2e/screens/approval-question.png`: result file
- `results/e2e/screens/export-notice.png`: result file
- `results/e2e/sockets.json`: result file
- `results/e2e/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_071621Z_claude-rust_0ab305a`
