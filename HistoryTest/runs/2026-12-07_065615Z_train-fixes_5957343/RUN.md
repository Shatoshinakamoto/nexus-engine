# 2026-12-07_065615Z_train-fixes_5957343 — media_signing + lora_train unit tests and lora_native after auto swept mode and key-folder fixes

- **Date (UTC) / duration:** 2026-12-07T06:56:15Z / 3.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5957343561bb721ef5b2134b29f16f97ce570a16 (plus uncommitted changes) / main
- **Area / components under test:** train-fixes (unit test)
- **Machine:** cloud container

## What was tested and why

media_signing (4 incl. key_at_path_leaves_an_existing_folder_alone), lora_native (9)

## How it was run

cargo test --release -p nexus-runtime --lib media_signing; --test lora_native

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 3.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5957343561bb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065615Z_train-fixes_5957343`
