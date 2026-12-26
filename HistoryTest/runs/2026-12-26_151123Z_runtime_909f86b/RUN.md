# 2026-12-26_151123Z_runtime_909f86b — Runtime tests that need free disk, run again

- **Date (UTC) / duration:** 2026-12-26T15:11:23Z / 247.0 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 909f86b0a1ec19173f836ed5a5f5a83099d53373 / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

The 14 tests in seven files that run 2026-12-26_141411Z_runtime_909f86b could not finish because the drive had less than the 10 to 16 GB the product keeps free

## How it was run

Build output of finished tests removed first, then only those seven files

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 102, failed 0, skipped 3 (tests); exit code 0; duration 247.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `909f86b0a1ec` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_151123Z_runtime_909f86b`
