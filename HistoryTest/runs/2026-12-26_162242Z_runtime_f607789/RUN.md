# 2026-12-26_162242Z_runtime_f607789 — Runtime library, nexus-share and nexus-redact after merging #599

- **Date (UTC) / duration:** 2026-12-26T16:22:42Z / 52.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f607789c506d8b22b23902450da8911d6e505402 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

library tests

## How it was run

cargo test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1889, failed 1, skipped 10 (tests); exit code 101; duration 52.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test --locked --lib -p nexus-runtime -p nexus-share -p nexus-redact

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_162242Z_runtime_f607789`
