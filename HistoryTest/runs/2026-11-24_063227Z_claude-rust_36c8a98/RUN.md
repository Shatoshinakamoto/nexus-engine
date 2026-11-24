# 2026-11-24_063227Z_claude-rust_36c8a98 — Installed Tauri deb: real-window end-to-end test (installed paths)

- **Date (UTC) / duration:** 2026-11-24T06:32:27Z / 2.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 5, packaging and release
- **Commit / branch / PR:** 36c8a98221f2e034ff618922a14139100e183adc / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The deb from the run above, installed with apt, tested as installed: /usr/bin/claude-rust with its resources (gateway bundle, service programs) in /usr/lib/NEXUS Desktop.

## How it was run

apt-get install <deb> as root, then as an ordinary user under xvfb-run and dbus-run-session: tests/e2e/tauri-smoke.mjs --app /usr/bin/claude-rust --resources '/usr/lib/NEXUS Desktop'.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 2.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

sudo apt-get install ./nexus-desktop-tauri_0.1.0_amd64.deb && xvfb-run -a dbus-run-session -- node claude-rust/tests/e2e/tauri-smoke.mjs --app /usr/bin/claude-rust --resources '/usr/lib/NEXUS Desktop'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_063227Z_claude-rust_36c8a98`
