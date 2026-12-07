# 2026-12-07_225348Z_develop-native-clickthrough_88a9b50-2 — run 2: Save to folder gave no confirmation; Credits reply 'upstream unreachable'

- **Date (UTC) / duration:** 2026-12-07T22:53:48Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI
- **Commit / branch / PR:** 88a9b507542fd6a02e839f7947f24429ff32600e / not recorded
- **Area / components under test:** develop-native-clickthrough (e2e test)
- **Machine:** cloud container

## What was tested and why

DEV-3 Save to folder and DEV-7 Credits AI review in the real Tauri window on the native runtime (Qwen2.5-Coder 1.5B Q8_0); run ct2 of 6 while fixing.

## How it was run

xvfb-run -a -s "-screen 0 1440x1000x24" dbus-run-session -- node tests/e2e/tauri-native-clickthrough.mjs --model qwen2.5-coder-1.5b-instruct-q8_0.gguf --develop --only "Develop: a new chat,Develop › Quality: attach,Develop › Brainstorm,Develop › Credits" (app and UI rebuilt between runs; the fixes are all in commit 88a9b507542fd6a02e839f7947f24429ff32600e)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

run 2: Save to folder gave no confirmation; Credits reply 'upstream unreachable'

passed 4, failed 2, skipped not counted.

## Failures and analysis

DEV-3: workspace.propose refused the missing docs/develop/brainstorm folder (product bug, fixed: save makes up to 4 inner folders after the confirmation); DEV-7: same default-model bug

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `88a9b507542f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_225348Z_develop-native-clickthrough_88a9b50-2`
