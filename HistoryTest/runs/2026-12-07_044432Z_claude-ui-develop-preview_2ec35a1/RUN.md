# 2026-12-07_044432Z_claude-ui-develop-preview_2ec35a1 — Coordinator panel click-through in the browser preview

- **Date (UTC) / duration:** 2026-12-07T04:44:32Z / 7.8 s
- **Requested by / task or thread:** Build coordinator workflows into NEXUS (CWF-9)
- **Commit / branch / PR:** 2ec35a13f34e8524fee87fabe7801758f3ca2e74 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Develop › Coordinator in the browser preview (demo bridge): threads, PC queue, reorder, free the PC (next thread told + handoff note), answer an irreversible decision with the recommended option, directive to every thread kept as a rule, accept a suggested rule, auto-decide switch, no page errors.

## How it was run

npm run build && npm run preview in claude-ui; node shoot.mjs <out> (Playwright Chromium, 1600x1100); script archived in artifacts/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2ec35a13f34e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/output/01-coordinator.png`: finished project after the run
- `projects/output/02-after-release.png`: finished project after the run
- `projects/output/03-directive-rules.png`: finished project after the run
- `projects/output/results.json`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_044432Z_claude-ui-develop-preview_2ec35a1`
