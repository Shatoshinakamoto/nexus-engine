# 2026-12-13_112946Z_claude-rust-package_50531c4 — NTI-PC-8 Windows NSIS install: nexus on PATH (relayed result)

- **Date (UTC) / duration:** 2026-12-13T11:29:46Z / not recorded
- **Requested by / task or thread:** NTI-PC-8
- **Commit / branch / PR:** 50531c4f / not recorded
- **Area / components under test:** claude-rust-package (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Windows check of NTI-43 + the PATH hook: per-user NSIS installer built with package.mjs --cli --fast-anything on the owner's PC.

## How it was run

Normal packaging on the PC at main 50531c4f; install; new terminal; nexus fast --version; uninstall; compare PATH and app data. The MSI was built but not installed (needs an admin prompt).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Reported by the PC pass: nexus fast --version answers in a new terminal; uninstall removed only its own PATH entry; app data unchanged. MSI install not run.

passed 1, failed not counted, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Result relayed in words by the coordinator from the PC pass (2026-12-13 11:29Z); the PC's own run folder, with logs, is expected in a later PC runs zip and supersedes this record.

## How to reproduce

Check out commit `50531c4f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_112946Z_claude-rust-package_50531c4`
