# 2026-12-13_004819Z_claude-ui_97a7d96 — claude-ui typecheck, i18n and tests after NTI-82 (Converge card)

- **Date (UTC) / duration:** 2026-12-13T00:48:19Z / 20.8 s
- **Requested by / task or thread:** NTI-82
- **Commit / branch / PR:** 97a7d96c42e1e4cd65e4abf987600522339d2835 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Desktop UI after adding the Converge card (DevelopConverge.tsx), converge types, the Bypass list entry and the browser-preview converge. tests/develop-converge.test.ts covers the summary words, the report card (plain-text rendering of a planted script title), the Bypass rule for a model's converge in a reply, and the preview's refusals.

## How it was run

npm run typecheck, npm run check:i18n, npm test (node:test via tsx).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 526, failed 0, skipped 3 (tests); exit code 0; duration 20.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci --ignore-scripts && npm run typecheck && npm run check:i18n && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_004819Z_claude-ui_97a7d96`
