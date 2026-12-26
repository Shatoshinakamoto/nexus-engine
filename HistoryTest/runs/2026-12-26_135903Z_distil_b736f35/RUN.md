# 2026-12-26_135903Z_distil_b736f35 — nexus-distil: unit and program tests with claims, results, verdicts and the choice of a provider

- **Date (UTC) / duration:** 2026-12-26T13:59:03Z / 5.2 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** b736f35a44df5ff0ea80fd525128732be0705891 / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** cloud container

## What was tested and why

The whole package after LTS-3, LTS-4 and DST-13.

## How it was run

cargo test, debug profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 83, failed 0, skipped 0 (tests); exit code 0; duration 5.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b736f35a44df` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135903Z_distil_b736f35`
