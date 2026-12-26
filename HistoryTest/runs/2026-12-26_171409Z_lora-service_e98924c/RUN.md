# 2026-12-26_171409Z_lora-service_e98924c — nexus-runtime: lessons inside the server, second provider, compared adapters

- **Date (UTC) / duration:** 2026-12-26T17:14:09Z / 271.8 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** e98924cf682b0bf9fbdb40bb0bcef52bb509507e / not recorded
- **Area / components under test:** lora-service (e2e test)
- **Machine:** cloud container

## What was tested and why

All library and program unit tests of nexus-runtime, a LoRA job repeated by a second machine (lora_service), lessons in a real server process (distil), passive training routes, desktop routes, HTTP integration.

## How it was run

cargo test, debug profile, small synthetic models

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 271.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `e98924cf682b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_171409Z_lora-service_e98924c`
