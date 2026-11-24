# 2026-11-24_033551Z_claude-ui_14fc234 — Shared UI type check and production build at the review-fix commit

- **Date (UTC) / duration:** 2026-11-24T03:35:51Z / 1.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (build test)
- **Machine:** cloud container

## What was tested and why

tsc --noEmit over src/ (shared/setup.ts with MAX_PROGRAM_PATH_CHARS, bridge/mock.ts using checkProgramPath) and vite.config.ts, then the production bundle with the strict CSP written into index.html. This dist/ is the one the Electron build below copies and the Tauri release build below embeds.

## How it was run

npm run build in claude-ui (tsc -p tsconfig.json --noEmit, then vite build).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_033551Z_claude-ui_14fc234`
