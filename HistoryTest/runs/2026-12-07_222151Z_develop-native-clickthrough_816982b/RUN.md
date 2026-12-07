# 2026-12-07_222151Z_develop-native-clickthrough_816982b — DEV-2/14/16 real-window checks, first run (found 32-token reply cap)

- **Date (UTC) / duration:** 2026-12-07T22:21:51Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI
- **Commit / branch / PR:** 816982b46cdaeeb4d090209ee70281b510cf59ae / not recorded
- **Area / components under test:** develop-native-clickthrough (e2e test)
- **Machine:** cloud container

## What was tested and why

Real Tauri window click-through of Develop checks DEV-2 plan apply, DEV-14 compact, DEV-16 stop counting with a real Qwen2.5-Coder GGUF on the native runtime.

## How it was run

xvfb-run tauri-native-clickthrough.mjs --develop --only Develop: on the pre-fix build

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

4 of 7 passed. DEV-2 and DEV-14 failed because the runtime default max_tokens 32 cut model replies; fixed in this commit by num_predict 2048.

passed 4, failed 3, skipped not counted.

## Failures and analysis

DEV-2 reply cut at 32 tokens; DEV-14 depends on DEV-2; read aloud has no speech model in cloud.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `816982b46cda` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `logs/tap.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_222151Z_develop-native-clickthrough_816982b`
