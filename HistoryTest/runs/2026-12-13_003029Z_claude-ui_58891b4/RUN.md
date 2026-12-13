# 2026-12-13_003029Z_claude-ui_58891b4 — claude-ui typecheck, i18n and full test suite after the Browser agent panel (NTI-78)

- **Date (UTC) / duration:** 2026-12-13T00:30:29Z / 20.9 s
- **Requested by / task or thread:** NTI-78
- **Commit / branch / PR:** 58891b4e1fee3fdfe618b08a7fd30fcab280bcbd (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Tools > Browser agent panel, lib/browse.ts helpers (site rule, start request, report rows), bridge types/transport/preview mock, and views-bridge naming the three new methods; plus the i18n catalog check and the whole UI test suite.

## How it was run

npm run typecheck; npm run check:i18n; npm test (tsx node:test over tests/*.test.ts).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 518, failed 0, skipped 3 (tests); exit code 0; duration 20.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm run typecheck && npm run check:i18n && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_003029Z_claude-ui_58891b4`
