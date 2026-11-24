# 2026-11-24_071810Z_security-scan_0ab305a — Dependency advisories after step N2 (final bundle id), rerun with the SBOM: what the Tauri installer ships (SBOM) and th

- **Date (UTC) / duration:** 2026-11-24T07:18:10Z / 1.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: universal app step N2, final name and bundle id
- **Commit / branch / PR:** 0ab305a4b7a5c83b3c45bda5c1ef2e39174f7bc9 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Known advisories for every package in the CycloneDX SBOM of the Tauri installer written at this commit by scripts/desktop-sbom.mjs --services (UI, gateway, claude-rust crates and the bundled service crates), and for the packaging tools in claude-electron/package-lock.json (electron-builder with the minimatch override) and claude-rust/package-lock.json (Tauri CLI). Each finding is sorted into accepted (security log), open (none since the SQLite fix of 2026-11-24) or new.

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

Check out commit `0ab305a4b7a5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_osv_sbom.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/osv-installers.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_071810Z_security-scan_0ab305a`
