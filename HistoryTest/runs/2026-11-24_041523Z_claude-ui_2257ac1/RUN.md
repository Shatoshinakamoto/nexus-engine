# 2026-11-24_041523Z_claude-ui_2257ac1 — Shared UI type check and production build at the PR 4c commit

- **Date (UTC) / duration:** 2026-11-24T04:15:23Z / 1.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (build test)
- **Machine:** cloud container

## What was tested and why

tsc --noEmit over src/ (shared/approval-pages.ts, the new bridge types and methods, the Activity inbox and Home's left-running offer) and vite.config.ts, then the production bundle with the strict CSP written into index.html. This dist/ is the one the Electron build below copies and the Tauri release build below embeds.

## How it was run

npm run build in claude-ui (tsc -p tsconfig.json --noEmit, then vite build).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm run build

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041523Z_claude-ui_2257ac1`
