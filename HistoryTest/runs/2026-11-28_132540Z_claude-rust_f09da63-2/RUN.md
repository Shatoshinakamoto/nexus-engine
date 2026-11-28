# 2026-11-28_132540Z_claude-rust_f09da63-2 — Tauri window smoke plus friction suite against the installed .deb

- **Date (UTC) / duration:** 2026-11-28T13:25:40Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** f09da63f196dab6b1ec96bf9b240d0d88e78e801 / claude/project-thread-4k41l7
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The same 36 checks against the installed package (.deb installed with dpkg, bundled single-executable gateway, no Node.js on the app's PATH), then the package was removed and its files were gone.

## How it was run

node claude-rust/scripts/package.mjs --bundles deb; dpkg -i; tauri-smoke.mjs --friction --app /usr/bin/nexus-desktop --resources '/usr/lib/NEXUS Desktop' --bundled-gateway; dpkg -r.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

36/36 pass; package 66.8 MiB; uninstall removed /usr/bin/nexus-desktop and /usr/lib/NEXUS Desktop. Upgrade over a previous build and settings import from preview ids were not run here (no previous build).

passed 36, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `f09da63f196d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/installed.log`: log of the run
- `logs/package-deb.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132540Z_claude-rust_f09da63-2`
