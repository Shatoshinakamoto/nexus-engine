# 2026-12-05_205120Z_proxy-mpx-linger_a280f4d — MPX-10 proxy linger field checks and full proxy unit tests

- **Date (UTC) / duration:** 2026-12-05T20:51:20Z / 3.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a280f4d92d877d20d236e009ea5196ab3c78ac88 / not recorded
- **Area / components under test:** proxy-mpx-linger (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy lib tests incl. linger_fields_are_checked_and_refused_for_ollama

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 68, failed 0, skipped 0 (tests); exit code 0; duration 3.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a280f4d92d87` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_205120Z_proxy-mpx-linger_a280f4d`
