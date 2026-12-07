# 2026-12-07_063054Z_claude-ui-develop-preview_ae0614f — Quality findings, schedule and Work hub click-through (QAH-9/10/12), 37 checks

- **Date (UTC) / duration:** 2026-12-07T06:30:54Z / 21.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ae0614fa71e4d2b7a6fa3c3699123f42fb9fb974 / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Previous 31 checks plus: Work hub folding, findings table with CWE-798, prompt carries findings, schedule next-run, Work hub four sub-panels and Coordinator inside.

## How it was run

vite build + preview on 127.0.0.1:4173, Playwright shoot.mjs (artifact)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 21.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node artifacts/shoot.mjs /tmp/out with vite preview running

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_063054Z_claude-ui-develop-preview_ae0614f`
