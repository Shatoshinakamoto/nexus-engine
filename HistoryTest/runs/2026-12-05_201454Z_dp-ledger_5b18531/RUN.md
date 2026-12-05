# 2026-12-05_201454Z_dp-ledger_5b18531 — DP privacy ledger across train-lora runs, LoRA DP, desktop routes, runtime unit tests, UI

- **Date (UTC) / duration:** 2026-12-05T20:14:54Z / 355.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5b185318 / main
- **Area / components under test:** dp-ledger (integration test)
- **Machine:** cloud container

## What was tested and why

dp_ledger unit tests, lora_dp (incl. composing two job runs and refusing a third over budget), desktop_routes, lora_native, nexus-runtime lib+bins, claude-ui unit suite, parity fixtures check

## How it was run

cargo test --release; npm test; generate-fixtures --check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 919, failed 1, skipped 4 (tests); exit code 101; duration 355.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `5b185318` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201454Z_dp-ledger_5b18531`
