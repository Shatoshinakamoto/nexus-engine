# 2026-12-13_101658Z_claude-ui_6ae8853 — NTI-PC-7 desktop fixes: pack Save as, Use in Develop inserts only

- **Date (UTC) / duration:** 2026-12-13T10:16:58Z / 97.8 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 6ae8853df43284c48838aa7a943af1612688991c (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui type check, i18n, develop/docs/roster/endpoints tests, build + ui-smoke after savePack and insert-only pending prompts

## How it was run

tsc --noEmit; node scripts/check-i18n.mjs; tsx --test 4 files; npm run build; node tests/ui-smoke.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 97.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npx tsc -p tsconfig.json --noEmit && for t in develop docs roster endpoints; do npx tsx --import ./tests/support/register.mjs --test tests/$t.test.ts; done && npm run -s build && node tests/ui-smoke.mjs --out /tmp/smoke

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_101658Z_claude-ui_6ae8853`
