# 2026-12-13_021820Z_claude-ui_d319159 — NTI-38 palette file preview: browser smoke test re-run after the axe animation wait

- **Date (UTC) / duration:** 2026-12-13T02:18:20Z / 94.2 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations)
- **Commit / branch / PR:** d319159bc26be022fcb959cbfff00de80b88fcc7 / not recorded
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

Same as run 2026-12-13_021615Z (NTI-38 @ palette preview, light + dark), after the smoke helper started waiting for finite CSS animations before each axe scan

## How it was run

npm run build, then tests/ui-smoke.mjs against the demo bridge

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 94.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm run -s build && node tests/ui-smoke.mjs --out $(mktemp -d)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_021820Z_claude-ui_d319159`
