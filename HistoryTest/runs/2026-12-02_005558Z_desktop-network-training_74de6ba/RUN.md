# 2026-12-02_005558Z_desktop-network-training_74de6ba — NT-09 runtime contract tests

- **Date (UTC) / duration:** 2026-12-02T00:55:58Z / 3.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 74de6baa / claude/project-thread-ys5ujq
- **Area / components under test:** desktop-network-training (integration test)
- **Machine:** cloud container

## What was tested and why

The status answer and toggle body the Network training card uses, and the generations HTTP flow the Adapter generations card uses, against a real router

## How it was run

cargo test -p nexus-runtime --test network_training_desktop_contract --test adapter_generations_http

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 3.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `74de6baa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_005558Z_desktop-network-training_74de6ba`
