# 2026-12-07_043210Z_lora-set-adapter_1524579 — lora_native tests incl. set_adapter_tensors (NT-12 lab helper)

- **Date (UTC) / duration:** 2026-12-07T04:32:10Z / 0.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1524579958809b3dc7822b5647d24843638b4962 (plus uncommitted changes) / main
- **Area / components under test:** lora-set-adapter (integration test)
- **Machine:** cloud container

## What was tested and why

tests/lora_native.rs, 9 tests

## How it was run

cargo test --release -p nexus-runtime --test lora_native

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `152457995880` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_043210Z_lora-set-adapter_1524579`
