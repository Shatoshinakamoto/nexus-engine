# 2026-11-24_063434Z_claude-rust_36c8a98 — Installed Tauri deb: real-window end-to-end test (installed paths), rerun with a readable output folder

- **Date (UTC) / duration:** 2026-11-24T06:34:34Z / 27.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 5, packaging and release
- **Commit / branch / PR:** 36c8a98221f2e034ff618922a14139100e183adc (plus uncommitted changes) / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The deb from the run above, installed with apt, tested as installed: /usr/bin/claude-rust with its resources (gateway bundle, service programs) in /usr/lib/NEXUS Desktop.

## How it was run

apt-get install <deb> as root, then as an ordinary user under xvfb-run and dbus-run-session: tests/e2e/tauri-smoke.mjs --app /usr/bin/claude-rust --resources '/usr/lib/NEXUS Desktop'.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 30, failed 0, skipped 0 (tests); exit code 0; duration 27.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

sudo apt-get install ./nexus-desktop-tauri_0.1.0_amd64.deb && xvfb-run -a dbus-run-session -- node claude-rust/tests/e2e/tauri-smoke.mjs --app /usr/bin/claude-rust --resources '/usr/lib/NEXUS Desktop'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tauri-e2e/data/audit.jsonl`: result file
- `results/tauri-e2e/data/claude-desktop.json`: result file
- `results/tauri-e2e/data/gateway.log`: result file
- `results/tauri-e2e/data/proxy.log`: result file
- `results/tauri-e2e/driver.log`: result file
- `results/tauri-e2e/results.json`: result file
- `results/tauri-e2e/screens/01-start.png`: result file
- `results/tauri-e2e/screens/02-home.png`: result file
- `results/tauri-e2e/screens/03-chat.png`: result file
- `results/tauri-e2e/screens/04-models.png`: result file
- `results/tauri-e2e/screens/05-tools.png`: result file
- `results/tauri-e2e/screens/06-workflows.png`: result file
- `results/tauri-e2e/screens/07-memory.png`: result file
- `results/tauri-e2e/screens/08-runtime.png`: result file
- `results/tauri-e2e/screens/09-activity.png`: result file
- `results/tauri-e2e/screens/10-help.png`: result file
- `results/tauri-e2e/screens/11-settings.png`: result file
- `results/tauri-e2e/screens/20-first-run.png`: result file
- `results/tauri-e2e/screens/21-after-skip.png`: result file
- `results/tauri-e2e/screens/21-skip-dialog.png`: result file
- `results/tauri-e2e/screens/approval-allow-focused.png`: result file
- `results/tauri-e2e/screens/approval-question.png`: result file
- `results/tauri-e2e/screens/export-notice.png`: result file
- `results/tauri-e2e/sockets.json`: result file
- `results/tauri-e2e/summary.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_063434Z_claude-rust_36c8a98`
