# 2026-12-26_190206Z_runtime_5abff26 — Runtime and proxy after merging main

- **Date (UTC) / duration:** 2026-12-26T19:02:06Z / 620.0 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 5abff266d752128c8652a48333a3a0bf9a463a93 / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

Format, lint and the tests around the routes both sides changed

## How it was run

post.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2102, failed 0, skipped 13 (tests); exit code 0; duration 620.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5abff266d752` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_190206Z_runtime_5abff26`
