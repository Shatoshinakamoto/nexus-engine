# 2026-12-06_112426Z_runtime-ar18-probe_6e732fd — AR-18 probe with global prefill budget 32

- **Date (UTC) / duration:** 2026-12-06T11:24:26Z / 90.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6e732fd24cc34f846a560068f33b5d85947ab0aa / not recorded
- **Area / components under test:** runtime-ar18-probe (bench test)
- **Machine:** cloud container

## What was tested and why

Same probe as 111822Z with NEXUS_BATCH_PREFILL_BUDGET=32

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 90.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6e732fd24cc3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_112426Z_runtime-ar18-probe_6e732fd`
