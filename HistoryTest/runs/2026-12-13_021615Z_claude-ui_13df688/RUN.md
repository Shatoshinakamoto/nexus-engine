# 2026-12-13_021615Z_claude-ui_13df688 — NTI-38 palette file preview: browser smoke test (light + dark)

- **Date (UTC) / duration:** 2026-12-13T02:16:15Z / 95.0 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations)
- **Commit / branch / PR:** 13df688ea4f89fe2d696dddd4b831c63175588c0 / not recorded
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

Production build of claude-ui driven in headless Chromium: the @ palette shows the first lines of the first file (src/main.py) as text, axe scan of the palette with the preview, Tab still attaches

## How it was run

npm run build, then tests/ui-smoke.mjs against the demo bridge

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 95.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cd claude-ui && npm run -s build && node tests/ui-smoke.mjs --out $(mktemp -d)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_021615Z_claude-ui_13df688`
