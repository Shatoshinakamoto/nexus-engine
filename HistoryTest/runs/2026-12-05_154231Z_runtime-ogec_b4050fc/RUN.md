# 2026-12-05_154231Z_runtime-ogec_b4050fc — OGEC-9: full nexus-runtime suite, no fail-fast

- **Date (UTC) / duration:** 2026-12-05T15:42:31Z / 316.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b4050fcbb5eab59b55575b2ececaed361045e624 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (other test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1183, failed 4, skipped 7 (tests); exit code 101; duration 316.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `b4050fcbb5ea` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_154231Z_runtime-ogec_b4050fc`
