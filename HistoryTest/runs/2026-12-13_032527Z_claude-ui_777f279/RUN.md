# 2026-12-13_032527Z_claude-ui_777f279 — NTI-108 part 2: claude-ui unit tests with the Explain the changes card

- **Date (UTC) / duration:** 2026-12-13T03:25:27Z / 21.4 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 777f2791248190eb7f2480630ab44d9c1e2f0e46 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Full claude-ui unit suite after adding the Develop Explain the changes card (develop.act explain types, helpers explainCounts/explainSummary/testRef/snippet/testLine, mock bridge case, DevelopExplain component) plus the TypeScript check.

## How it was run

npx tsc -p tsconfig.json --noEmit, then npm test in claude-ui.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 565, failed 0, skipped 2 (tests); exit code 0; duration 21.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npx tsc -p tsconfig.json --noEmit && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_032527Z_claude-ui_777f279`
