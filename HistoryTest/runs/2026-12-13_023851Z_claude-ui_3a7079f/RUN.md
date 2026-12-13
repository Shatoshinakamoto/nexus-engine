# 2026-12-13_023851Z_claude-ui_3a7079f — NTI-38 other apps' skills: browser smoke test (light + dark)

- **Date (UTC) / duration:** 2026-12-13T02:38:51Z / 100.0 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations)
- **Commit / branch / PR:** 3a7079fa11c2ebffda20d14e8ff830e07a8221e3 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

Production build of claude-ui in headless Chromium against the demo bridge: attach the demo skills folder (/home/[REDACTED:username]/.claude/skills) next to the project, the @ palette lists its skill marked 'from skills', axe scan with that list open, Tab attaches it as a skill block; all earlier checks

## How it was run

npm run build, then tests/ui-smoke.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 100.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_023851Z_claude-ui_3a7079f`
