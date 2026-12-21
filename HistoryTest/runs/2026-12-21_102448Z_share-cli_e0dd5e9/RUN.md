# 2026-12-21_102448Z_share-cli_e0dd5e9 — CSH-11: nexus share CLI

- **Date (UTC) / duration:** 2026-12-21T10:24:48Z / 31.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e0dd5e9d080aa8db2edd2bb678039edcac3a0dff / not recorded
- **Area / components under test:** share-cli (unit test)
- **Machine:** cloud container

## What was tested and why

share_cli unit tests (runtime URL rules, request plans, refusals, manifest cap), nexus binary help and URL refusal

## How it was run

cloud cargo in claude-rust

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 31.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e0dd5e9d080a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_102448Z_share-cli_e0dd5e9`
