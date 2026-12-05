# 2026-12-05_202829Z_runtime-mpx-params-lib_e6545e3 — nexus-runtime library tests after MPX-9

- **Date (UTC) / duration:** 2026-12-05T20:28:29Z / 103.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e6545e3f3b5f182cb2a9f69fcd7cfaf6ea50ffa4 / not recorded
- **Area / components under test:** runtime-mpx-params-lib (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime lib unit tests (sampler, stream, serving, engine)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 903, failed 1, skipped 4 (tests); exit code 101; duration 103.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `e6545e3f3b5f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_202829Z_runtime-mpx-params-lib_e6545e3`
