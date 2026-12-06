# 2026-12-06_111147Z_runtime-spec-probe_42d9424 — AR-10 auto-off: speculation probe re-run

- **Date (UTC) / duration:** 2026-12-06T11:11:47Z / 168.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 42d942481bdc48037f376c1fd42061c5ae0e7923 / not recorded
- **Area / components under test:** runtime-spec-probe (bench test)
- **Machine:** cloud container

## What was tested and why

Same probe as 110214Z with auto-off built in

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 168.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `42d942481bdc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_111147Z_runtime-spec-probe_42d9424`
