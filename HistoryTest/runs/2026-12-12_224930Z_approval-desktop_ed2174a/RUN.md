# 2026-12-12_224930Z_approval-desktop_ed2174a — NTI-86 desktop: claude-ui type check, i18n check, parity fixtures up to date

- **Date (UTC) / duration:** 2026-12-12T22:49:30Z / 2.5 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** ed2174ab785984858f0341e71162f71ec1173570 / not recorded
- **Area / components under test:** approval-desktop (build test)
- **Machine:** cloud container

## What was tested and why

TypeScript type check of the window code after NTI-86 (types, transport, mock, Activity, Tools, launch, config), the strings catalog check, and that claude-rust/parity/fixtures.json matches the TypeScript answers.

## How it was run

npm run typecheck; npm run check:i18n; tsx claude-rust/parity/generate-fixtures.ts --check (one shell script, set -euo pipefail).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm run typecheck && npm run check:i18n && ./node_modules/.bin/tsx ../claude-rust/parity/generate-fixtures.ts --check

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_224930Z_approval-desktop_ed2174a`
