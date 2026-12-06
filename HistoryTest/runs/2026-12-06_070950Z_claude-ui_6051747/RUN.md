# 2026-12-06_070950Z_claude-ui_6051747 — claude-ui tests: local servers, other code hosts, connectors from other apps

- **Date (UTC) / duration:** 2026-12-06T07:09:50Z / 10.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 6051747cc8a8e3679bfac1ae67ea4404afb12af3 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

UI unit tests incl. more-connections (local presets on loopback, address rule per kind, repository names for GitHub/GitLab/Codeberg/Gitea with traversal refused, Antigravity and LM Studio connectors)

## How it was run

npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 299, failed 0, skipped 0 (tests); exit code 0; duration 10.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6051747cc8a8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_070950Z_claude-ui_6051747`
