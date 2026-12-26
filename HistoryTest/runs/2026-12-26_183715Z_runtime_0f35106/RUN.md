# 2026-12-26_183715Z_runtime_0f35106 — Runtime and proxy after merging main

- **Date (UTC) / duration:** 2026-12-26T18:37:15Z / 548.2 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 0f35106d4ff73aec85017bacc99904022618e4ee / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

Format, lint and the tests around the routes both sides changed

## How it was run

post.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2078, failed 0, skipped 13 (tests); exit code 0; duration 548.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0f35106d4ff7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183715Z_runtime_0f35106`
