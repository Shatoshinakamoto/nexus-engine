# 2026-11-24_104904Z_security-scan_62a8d82 — Dependency advisories Windows-run fixes after PR #19: what the Tauri installer ships (SBOM) and the packaging tools

- **Date (UTC) / duration:** 2026-11-24T10:49:04Z / 1.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows-run fixes after PR #19
- **Commit / branch / PR:** 62a8d8294b3113f70c4386cec99014c4fd81b638 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Known advisories for every package in the CycloneDX SBOM of the Tauri installer written at this commit by scripts/desktop-sbom.mjs --services (UI, gateway, claude-rust crates and the bundled service crates), and for the packaging tools in claude-rust/package-lock.json (Tauri CLI, postject; the Electron lock file is gone with the shell). Each finding is sorted into accepted (security log), open (none since the SQLite fix of 2026-11-24) or new.

## How it was run

python3 -I check_osv_sbom.py (in artifacts/) runs osv-scanner scan --format json -L <each SBOM> -L <each lock file>; exit 0 when nothing is new.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `62a8d8294b31` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_osv_sbom.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/osv-installers.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_104904Z_security-scan_62a8d82`
