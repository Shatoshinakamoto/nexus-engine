# 2026-11-23_151345Z_claude-electron_e5cadeb — Electron shell type check and bundle (with umask 077)

- **Date (UTC) / duration:** 2026-11-23T15:13:45Z / 0.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** e5cadebc8c1661fcb8b243db2910c449aafb3c2f / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (build test)
- **Machine:** cloud container

## What was tested and why

Rebuild of build/ for the smoke test: tsc --noEmit, then the esbuild bundles of the main process and the preload, the claude-ui dist copied without symlinks, and build/manifest.json with the SHA-256 of every file.

## How it was run

npm run build in claude-electron (typecheck, then node scripts/build.mjs).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm run build && cd ../claude-electron && npm ci && npm run build

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_151345Z_claude-electron_e5cadeb`
