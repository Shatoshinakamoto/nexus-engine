# 2026-11-23_135802Z_security-scan_5900045 — osv-scanner of claude-ui/package-lock.json against OSV.dev

- **Date (UTC) / duration:** 2026-11-23T13:58:02Z / 0.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (shared UI step)
- **Commit / branch / PR:** 59000456f70e353c755fbc12c87a2b37fa5f9792 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

The same locked packages checked against OSV.dev, which merges the GitHub Advisory Database and other ecosystem sources, as a second opinion to npm audit.

## How it was run

osv-scanner 2.7.1 (built from the Go module proxy with checksum verification) scan source --lockfile claude-ui/package-lock.json. Only package names and versions are sent to api.osv.dev. The JSON report in results/ came from the same scan with --format json run a moment before.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0; exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

osv-scanner scan source --lockfile claude-ui/package-lock.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/osv-claude-ui.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_135802Z_security-scan_5900045`
