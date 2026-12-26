# 2026-12-26_170159Z_distil_2421b5a — Distillation and LoRA records: repeat, effect, share

- **Date (UTC) / duration:** 2026-12-26T17:01:59Z / 25.1 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 2421b5a486324667068d60259e84a4c66d1e3160 / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** cloud container

## What was tested and why

The whole nexus-distil package after LTS-5, LTS-7 and DST-8: drawn repeats, compared adapters, benchmark effect records, sharing with a leak warning, patient file replacement.

## How it was run

cargo test, debug profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 103, failed 0, skipped 0 (tests); exit code 0; duration 25.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2421b5a48632` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_170159Z_distil_2421b5a`
