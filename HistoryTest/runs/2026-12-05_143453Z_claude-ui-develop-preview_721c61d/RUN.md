# 2026-12-05_143453Z_claude-ui-develop-preview_721c61d — Develop tab in the browser preview (mock bridge), Chromium screenshots

- **Date (UTC) / duration:** 2026-12-05T14:34:53Z / 8.5 s
- **Requested by / task or thread:** Develop tab thread
- **Commit / branch / PR:** 721c61d13428d6d3e28a4eb43863c78f294206b9 / claude/project-thread-lyy4qa
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Every Develop sub-tab and the IDE/ADE placeholder render without page errors; Routing appears only after dev-orchestrator is switched on.

## How it was run

vite build + vite preview on 127.0.0.1:4173 with the mock bridge; Playwright Chromium 1440x1000; script in artifacts/. Screenshots are not committed (images); they were shared with the owner.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 8.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npx vite build && npx vite preview --host 127.0.0.1 --port 4173 & node <run>/artifacts/shoot.mjs /tmp/devshots

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143453Z_claude-ui-develop-preview_721c61d`
