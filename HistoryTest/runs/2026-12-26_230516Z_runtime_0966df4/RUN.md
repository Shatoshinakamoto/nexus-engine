# 2026-12-26_230516Z_runtime_0966df4 — CAP-415/437 context folding after keeping related older lines

- **Date (UTC) / duration:** 2026-12-26T23:05:16Z / 852.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0966df499c27aeb53e1bb15a054c7969e1328037 / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Same measurement as 2026-12-26_223601Z after the CAP-415 fix

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The log holds the numbers per case set.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 852.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0966df499c27` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_230516Z_runtime_0966df4`
