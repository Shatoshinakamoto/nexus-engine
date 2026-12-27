# 2026-12-26_195510Z_body-and-catdb_388859d — Embodied databases, category database, site learning and the crates that use them

- **Date (UTC) / duration:** 2026-12-26T19:55:10Z / 181.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 388859da97915acbdc483228cd14499be1d8aea2 / not recorded
- **Area / components under test:** body-and-catdb (unit test)
- **Machine:** cloud container

## What was tested and why

Repairs in three database crates: who may give a map or a skill to whom, what a source is, which passage a number means, links with a secret, what a model is shown.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 691, failed 0, skipped 0 (tests); exit code 0; duration 181.7 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_195510Z_body-and-catdb_388859d`
