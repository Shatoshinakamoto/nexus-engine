# 2026-12-07_222224Z_claude-ui_816982b — claude-ui suite + CLI-9 cli-programs tests after num_predict/Think/CLI-9 change

- **Date (UTC) / duration:** 2026-12-07T22:22:24Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI
- **Commit / branch / PR:** 816982b46cdaeeb4d090209ee70281b510cf59ae / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests for the DEV-18 think budget, 2048 default reply tokens, and the CLI-9 installer allow-list of terminal programs.

## How it was run

claude-ui: npm test; claude-rust: node --test tests/scripts/cli-programs.test.mjs

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-ui 374/374 pass; cli-programs 2/2 pass.

passed 376, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `816982b46cda` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cliprog.log`: log of the run
- `logs/uitest.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_222224Z_claude-ui_816982b`
