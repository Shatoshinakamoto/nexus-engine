# 2026-12-13_083406Z_claude-ui_12c509d — NXDB-39b: NXDB stores card, window rules and endpoint builders: claude-ui unit tests + typecheck

- **Date (UTC) / duration:** 2026-12-13T08:34:06Z / 21.4 s
- **Requested by / task or thread:** NXDB-39b desktop card (Design the new database LLM architecture)
- **Commit / branch / PR:** 12c509d3e205d858ffc8bccd0186f0545b2aefd7 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

The whole claude-ui unit suite after adding the NXDB stores card: tests/nxdb.test.ts (store name/path/model/budget rules, add/remove bodies, preview body, nxdb endpoint builders keep documented keys only and refuse bad store lists, nxdbConfigSet is sensitive, error codes in plain words), tests/endpoints.test.ts (shared hostile body reaches every builder incl. the new ones) and every other window test; then the TypeScript typecheck.

## How it was run

npm ci (lockfile) in claude-ui, then npm test (tsx + node:test) and npm run typecheck (tsc --noEmit).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 585, failed 0, skipped 3 (tests); exit code 0; duration 21.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm test && npm run typecheck

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_083406Z_claude-ui_12c509d`
