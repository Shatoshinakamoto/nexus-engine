# 2026-12-07_222151Z_develop-native-clickthrough_816982b-2 — DEV-2/14/16 real-window checks after num_predict fix

- **Date (UTC) / duration:** 2026-12-07T22:21:51Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI
- **Commit / branch / PR:** 816982b46cdaeeb4d090209ee70281b510cf59ae / not recorded
- **Area / components under test:** develop-native-clickthrough (e2e test)
- **Machine:** cloud container

## What was tested and why

Same click-through after the 2048-token reply fix and Plan-mode Apply all step.

## How it was run

xvfb-run -a dbus-run-session node tests/e2e/tauri-native-clickthrough.mjs --model qwen2.5-coder-1.5b q8_0 --develop --only Develop:

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

6 of 7. DEV-2 goal 'Ship the NEXUS CLI' added to the board; DEV-16 model replied BANANA after stop; DEV-14 /compact made a 332-char summary and the model still named the goal.

passed 6, failed 1, skipped not counted.

## Failures and analysis

Read aloud: no speech model in the harness models folder (expected; DEV-29 PC check).

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `816982b46cda` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_222151Z_develop-native-clickthrough_816982b-2`
