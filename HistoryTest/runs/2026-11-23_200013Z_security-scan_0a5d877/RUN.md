# 2026-11-23_200013Z_security-scan_0a5d877 — osv-scanner over the three desktop lockfiles: only the accepted Rust advisories?

- **Date (UTC) / duration:** 2026-11-23T20:00:13Z / 1.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: final scans before push
- **Commit / branch / PR:** 0a5d877fe2f5f0aac52e9590999cf4063d9fc5e7 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Known vulnerabilities and advisories, live from OSV.dev, for every package in claude-rust/Cargo.lock, claude-ui/package-lock.json and claude-electron/package-lock.json, compared with the advisories accepted in docs/SECURITY-LOG.md (glib RUSTSEC-2024-0429 / GHSA-wrw7-89jp-8q8g and five unmaintained notices). Final check before the push.

## How it was run

osv-scanner 2.7.1 through artifacts/check_osv.py: osv-scanner scan source --format json with one --lockfile per file; the script lists every advisory and exits 1 only when an advisory outside the accepted list appears. The JSON report is in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0a5d877fe2f5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_osv.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/osv-report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_200013Z_security-scan_0a5d877`
