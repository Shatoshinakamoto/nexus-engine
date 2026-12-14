# 2026-12-12_225709Z_approval-desktop_b1281ff — NTI-86 desktop after merging main: claude-ui suite, typecheck, i18n

- **Date (UTC) / duration:** 2026-12-12T22:57:09Z / 23.1 s
- **Requested by / task or thread:** Claude (thread Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** b1281ff043fe3547253e704ccac9222112c34d98 (plus uncommitted changes) / not recorded
- **Area / components under test:** approval-desktop (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui full test suite plus typecheck and the i18n key check after merging origin/main (another thread's NTI-96/97 touched the bridge types and the views-bridge test).

## How it was run

npm test; npm run typecheck; npm run check:i18n (bash -c, set -euo pipefail)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 514, failed 0, skipped 3 (tests); exit code 0; duration 23.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm test && npm run typecheck && npm run check:i18n

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_225709Z_approval-desktop_b1281ff`
