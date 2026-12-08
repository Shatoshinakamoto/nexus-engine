# 2026-12-08_074806Z_develop-native-clickthrough_e8d6004 — G-20 Import from the P2P-AI IDE on the Develop project page, run 1

- **Date (UTC) / duration:** 2026-12-08T07:48:06Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI
- **Commit / branch / PR:** e8d6004b5bb76eadfe513c60bcd5c7ac19559ab0 / not recorded
- **Area / components under test:** develop-native-clickthrough (e2e test)
- **Machine:** cloud container

## What was tested and why

Real Tauri window: paste the IDE export into Develop > project Settings > Import from the P2P-AI IDE.

## How it was run

NEXUS_IDE_EXPORT=<IDE export> xvfb-run ... tauri-native-clickthrough.mjs --develop --only 'Develop: a new chat,Develop › Project'

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 of 4: the harness clicked the app sidebar's Settings, not the project page's

passed 3, failed 1, skipped not counted.

## Failures and analysis

harness xpath matched the app Settings button (fixed: scoped to the project header)

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `e8d6004b5bb7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `logs/tap.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_074806Z_develop-native-clickthrough_e8d6004`
