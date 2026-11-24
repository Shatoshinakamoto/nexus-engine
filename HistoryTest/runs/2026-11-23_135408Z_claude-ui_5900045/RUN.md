# 2026-11-23_135408Z_claude-ui_5900045 — Shared UI type check and production build

- **Date (UTC) / duration:** 2026-11-23T13:54:08Z / 1.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (shared UI step)
- **Commit / branch / PR:** 59000456f70e353c755fbc12c87a2b37fa5f9792 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (build test)
- **Machine:** cloud container

## What was tested and why

tsc --noEmit over src/ and vite.config.ts, then the production bundle with the strict CSP written into index.html.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_135408Z_claude-ui_5900045`
