# 2026-12-26_195814Z_body-and-catdb-runtime_388859d — nexus-runtime with the changed database crates

- **Date (UTC) / duration:** 2026-12-26T19:58:14Z / 1341.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 388859da97915acbdc483228cd14499be1d8aea2 / not recorded
- **Area / components under test:** body-and-catdb-runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The server and commands that use the three changed crates.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3696, failed 32, skipped 122 (tests); exit code 101; duration 1341.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `388859da9791` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_195814Z_body-and-catdb-runtime_388859d`
