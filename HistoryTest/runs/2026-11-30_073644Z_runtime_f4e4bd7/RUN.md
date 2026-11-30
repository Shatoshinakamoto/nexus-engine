# 2026-11-30_073644Z_runtime_f4e4bd7 — Full nexus-runtime lib and bin tests after NT-01

- **Date (UTC) / duration:** 2026-11-30T07:36:44Z / 18.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f4e4bd7 / claude/project-thread-ys5ujq
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check: media_signing refactor and new update subcommand must not break the runtime

## How it was run

cargo test -p nexus-runtime --lib --bins

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 667, failed 0, skipped 3 (tests); exit code 0; duration 18.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f4e4bd7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_073644Z_runtime_f4e4bd7`
