# 2026-11-23_204358Z_security-scan_1a29e77 — Dependency advisories: the 18 packages bundled into the MCP gateway and the desktop lockfiles

- **Date (UTC) / duration:** 2026-11-23T20:43:58Z / 1.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Whether any package bundled into gateway.js (listed in gateway-packages.json, from the root package-lock.json) has a known advisory, and whether the desktop lockfiles (claude-rust/Cargo.lock, claude-ui and claude-electron package-lock.json) still hold only the six accepted Rust advisories of docs/SECURITY-LOG.md. Advisories on root-lockfile packages that are not bundled (development tools, other workspace packages) are listed for information; they do not ship in the desktop apps.

## How it was run

python3 -I check_osv_gateway.py (copied into artifacts/) runs osv-scanner scan source --format json over package-lock.json and the three desktop lockfiles, then classifies each finding. Exit 0 when nothing fails.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1a29e7721d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_osv_gateway.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gateway-osv.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_204358Z_security-scan_1a29e77`
