# 2026-11-23_135801Z_security-scan_5900045 — npm audit of claude-ui/package-lock.json (all severities)

- **Date (UTC) / duration:** 2026-11-23T13:58:01Z / 0.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (shared UI step)
- **Commit / branch / PR:** 59000456f70e353c755fbc12c87a2b37fa5f9792 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Known advisories for every package locked in claude-ui (React, Vite, TypeScript, tsx, axe-core and their dependencies), checked against the npm registry's advisory service.

## How it was run

npm audit in claude-ui after npm ci. The JSON report in results/ came from npm audit --json run a moment before against the same lockfile.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm audit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/npm-audit.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_135801Z_security-scan_5900045`
