# 2026-12-13_014047Z_claude-ui_921722a — NTI-11 follow-up: claude-ui typecheck, i18n and unit suite with the Render JavaScript switch

- **Date (UTC) / duration:** 2026-12-13T01:40:47Z / 20.7 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 921722a09d48332e1d143b733523229472db5ab0 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-ui unit suite after adding the Learned sites Render JavaScript switch (tests/sitelearn.test.ts: the key passes the bridge, an extra renderer key is dropped, settings drop render_javascript, refusal texts).

## How it was run

npm run typecheck, check:i18n and the node:test suite in claude-ui.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 548, failed 0, skipped 2 (tests); exit code 0; duration 20.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm run -s typecheck && npm run -s check:i18n && npm test -s

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_014047Z_claude-ui_921722a`
