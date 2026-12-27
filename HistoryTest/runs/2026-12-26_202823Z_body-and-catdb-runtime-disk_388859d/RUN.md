# 2026-12-26_202823Z_body-and-catdb-runtime-disk_388859d — nexus-runtime programs that need free disk space

- **Date (UTC) / duration:** 2026-12-26T20:28:23Z / 373.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 388859da97915acbdc483228cd14499be1d8aea2 / not recorded
- **Area / components under test:** body-and-catdb-runtime-disk (unit test)
- **Machine:** cloud container

## What was tested and why

The seven test programs of the run before that stopped at the free-space floor of 10 GiB, again with more free space.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 105, failed 0, skipped 3 (tests); exit code 0; duration 373.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `388859da9791` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_202823Z_body-and-catdb-runtime-disk_388859d`
