# 2026-12-07_194248Z_drive-safeguards_975f1bb — Fix two labelling defects found by the PC pass (integrity baseline, slice recheck)

- **Date (UTC) / duration:** 2026-12-07T19:42:48Z / 27.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 975f1bbe9d07fb182d42d9f3790de8ef91f906c8 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

integrity-check confirms a new baseline with a second read (third read decides); slice-run recheck calls a range transient whenever the quiet re-read matches any sweep

## How it was run

cargo test -p nexus-ollama --lib; integrity_watch_task

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 158, failed 0, skipped 0 (tests); exit code 0; duration 27.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `975f1bbe9d07` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_194248Z_drive-safeguards_975f1bb`
