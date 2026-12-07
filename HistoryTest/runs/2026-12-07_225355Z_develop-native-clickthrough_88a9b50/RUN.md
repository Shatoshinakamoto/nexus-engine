# 2026-12-07_225355Z_develop-native-clickthrough_88a9b50 — run 5: all 6 pass, but the model copied usedIn src/kquant.rs from the prompt example

- **Date (UTC) / duration:** 2026-12-07T22:53:55Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI
- **Commit / branch / PR:** 88a9b507542fd6a02e839f7947f24429ff32600e / not recorded
- **Area / components under test:** develop-native-clickthrough (e2e test)
- **Machine:** cloud container

## What was tested and why

DEV-3 Save to folder and DEV-7 Credits AI review in the real Tauri window (Qwen2.5-Coder 1.5B Q8_0); run 5 of 6 (archived after run 6).

## How it was run

same command as the other runs of this commit

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

6 checks passed, but the credit's usedIn was the example's file

passed 6, failed 0, skipped not counted.

## Failures and analysis

credit file came from the prompt example, not the finding

## Verdict: invalid

The model copied usedIn from the creditAdd example in the prompt, so the pass did not show a real review. Example made neutral; check now requires the finding's file (run 6 passes).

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_225355Z_develop-native-clickthrough_88a9b50`
