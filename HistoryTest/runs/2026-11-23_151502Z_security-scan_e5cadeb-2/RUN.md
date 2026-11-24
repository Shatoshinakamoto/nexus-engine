# 2026-11-23_151502Z_security-scan_e5cadeb-2 — osv-scanner of claude-electron/package-lock.json against OSV.dev

- **Date (UTC) / duration:** 2026-11-23T15:15:02Z / 0.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** e5cadebc8c1661fcb8b243db2910c449aafb3c2f / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Second, independent check of the Electron shell's lockfile against OSV.dev (GitHub, npm and other advisory sources).

## How it was run

osv-scanner 2.7.1 scan source --lockfile claude-electron/package-lock.json (live query to api.osv.dev).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

osv-scanner scan source --lockfile claude-electron/package-lock.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_151502Z_security-scan_e5cadeb-2`
