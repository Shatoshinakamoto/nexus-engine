# 2026-12-26_180808Z_distil_64beeaf — Distillation and LoRA records with the gateway's demand

- **Date (UTC) / duration:** 2026-12-26T18:08:08Z / 12.8 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 64beeaf8327383be8421892536a6d1c4bfdcdc51 / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** cloud container

## What was tested and why

The whole nexus-distil package: records, choice, repeat, sharing, one release for command and desktop, shares of skills from a gateway's demand file.

## How it was run

cargo test, debug profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 105, failed 0, skipped 0 (tests); exit code 0; duration 12.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `64beeaf83273` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_180808Z_distil_64beeaf`
