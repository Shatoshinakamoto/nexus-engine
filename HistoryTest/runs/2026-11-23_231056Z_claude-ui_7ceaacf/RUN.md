# 2026-11-23_231056Z_claude-ui_7ceaacf — Shared UI type check and production build with the setup wizard

- **Date (UTC) / duration:** 2026-11-23T23:10:56Z / 1.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (build test)
- **Machine:** cloud container

## What was tested and why

tsc --noEmit over src/ (with the new views/Setup.tsx, shared/setup.ts and shared/studio-import.ts) and vite.config.ts, then the production bundle with the strict CSP written into index.html. This dist/ is the one the Electron build below copies and the Tauri release build below embeds.

## How it was run

npm run build in claude-ui (tsc -p tsconfig.json --noEmit, then vite build).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231056Z_claude-ui_7ceaacf`
