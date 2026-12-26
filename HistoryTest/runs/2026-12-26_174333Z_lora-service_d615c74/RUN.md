# 2026-12-26_174333Z_lora-service_d615c74 — nexus-runtime: LoRA jobs for other machines from the desktop (LTS-8)

- **Date (UTC) / duration:** 2026-12-26T17:43:33Z / 618.8 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** d615c747e78d1463e76e15b505d675792600419e / not recorded
- **Area / components under test:** lora-service (e2e test)
- **Machine:** cloud container

## What was tested and why

All library and program unit tests of nexus-runtime, an order from the desktop to a checked adapter (lora_service), the orders and lessons routes in a real server process (distil), passive training routes, desktop routes, HTTP integration.

## How it was run

cargo test, debug profile, small synthetic models, one compiler at a time

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1875, failed 6, skipped 13 (tests); exit code 101; duration 618.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `d615c747e78d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_174333Z_lora-service_d615c74`
