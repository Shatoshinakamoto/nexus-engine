# 2026-12-13_032602Z_claude-ui_777f279 — NTI-108 part 2: UI smoke with the Explain the changes card

- **Date (UTC) / duration:** 2026-12-13T03:26:02Z / 102.2 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 777f2791248190eb7f2480630ab44d9c1e2f0e46 / not recorded
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

Headless Chromium smoke of the built claude-ui against the mock bridge. New steps: Develop > Work · Plan · Ideas > Plan tab, the Explain the changes card refuses an option-looking range (status text), shows the outline table, opens Show the code of greet and checks the snippet holds def greet(name):, then an axe accessibility scan.

## How it was run

npm run -s build, then node tests/ui-smoke.mjs --out a temp folder; report.json copied into results.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 102.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && NODE_PATH=/opt/node-tools/node_modules npm run -s build && node tests/ui-smoke.mjs --out $(mktemp -d)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_032602Z_claude-ui_777f279`
