# 2026-12-06_202430Z_claude-ui-develop-preview_e60be9e — Preview click-through: local connectors (DEV-36), results and screenshots

- **Date (UTC) / duration:** 2026-12-06T20:24:30Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** e60be9e286a0dfd05db6d63be7ea66dcc3d4bdb8 / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Same click-through as 2026-12-06_202400Z (run again to keep results.json and screenshots with the record): isolation note, pinned Files preset with shared folder, argument chips, save, Check tools, refusal of bash -c and LD_PRELOAD before any dialog, local connector switched on in a Develop chat.

## How it was run

node shoot.mjs /tmp/devshots7/run4 against vite preview on 127.0.0.1:4173

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `e60be9e286a0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/01-local-connector-form.png`: other evidence
- `artifacts/02-local-connector-running.png`: other evidence
- `artifacts/03-refusals.png`: other evidence
- `artifacts/04-develop-connectors.png`: other evidence
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_202430Z_claude-ui-develop-preview_e60be9e`
