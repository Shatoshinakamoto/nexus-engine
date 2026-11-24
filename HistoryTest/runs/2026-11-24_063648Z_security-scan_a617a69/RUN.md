# 2026-11-24_063648Z_security-scan_a617a69 — Dependency advisories at the PR 5 packaging commit: what the Tauri installer ships (SBOM) and the packaging tools

- **Date (UTC) / duration:** 2026-11-24T06:36:48Z / 1.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 5, packaging and release
- **Commit / branch / PR:** a617a69fa4b0900ddbdd5db7871c81709f8cc723 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Known advisories for every package in the CycloneDX SBOM of the Tauri installer written by the recorded package run (UI, gateway, claude-rust crates and the bundled service crates), and for the packaging tools in claude-electron/package-lock.json (electron-builder with the minimatch override) and claude-rust/package-lock.json (Tauri CLI). Each finding is sorted into accepted (security log), open (SQLite, left for the owner on 2026-11-24) or new.

## How it was run

python3 -I check_osv_sbom.py (in artifacts/) runs osv-scanner scan --format json -L <each SBOM> -L <each lock file>; exit 0 when nothing is new.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a617a69fa4b0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_osv_sbom.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/osv-installers.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_063648Z_security-scan_a617a69`
