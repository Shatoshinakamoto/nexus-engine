# 2026-12-07_213603Z_runtime-fitcards_f90dde7 — RTM-4 fit cards: unit tests (sign/verify/tamper/hostile/fixtures)

- **Date (UTC) / duration:** 2026-12-07T21:36:03Z / 0.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f90dde799c436b6b541c4525a90f8c7652319a63 / not recorded
- **Area / components under test:** runtime-fitcards (unit test)
- **Machine:** cloud container

## What was tested and why

fit_card.rs validation, Ed25519 sign/verify, tamper detection, hostile inputs, committed signed fixtures

## How it was run

cargo test --release -p nexus-runtime --lib fit_card; schema check of fixtures with python jsonschema

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f90dde799c43` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/measured.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_213603Z_runtime-fitcards_f90dde7`
