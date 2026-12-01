# 2026-12-01_002329Z_runtime_953dbaa — Full nexus-runtime lib + bins suite (auto-tune)

- **Date (UTC) / duration:** 2026-12-01T00:23:29Z / 20.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 953dbaa2 / claude/project-thread-ys5ujq
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime library and binary unit tests

## How it was run

cargo test --release -p nexus-runtime --lib --bins

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 754, failed 0, skipped 3 (tests); exit code 0; duration 20.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `953dbaa2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_002329Z_runtime_953dbaa`
