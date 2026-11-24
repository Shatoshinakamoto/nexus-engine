# 2026-11-23_150701Z_claude-ui_7071daf — Shared UI type check and production build (for the Electron shell)

- **Date (UTC) / duration:** 2026-11-23T15:07:01Z / 1.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** 7071daf49b06d88e96e2c8fffd8b6557b33504e3 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (build test)
- **Machine:** cloud container

## What was tested and why

tsc --noEmit and the Vite production bundle with the strict CSP, rebuilt after the bridge follow-ups; claude-electron serves this dist/ folder from app://nexus/.

## How it was run

npm run build in claude-ui (tsc -p tsconfig.json --noEmit, then vite build).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_150701Z_claude-ui_7071daf`
