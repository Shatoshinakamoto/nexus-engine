# 2026-12-01_023128Z_docs_c32b3cd — Docs checks after NNS-6 docs

- **Date (UTC) / duration:** 2026-12-01T02:31:28Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c32b3cdc3833089d77ff50c5ec0002afaff3255e / claude/project-thread-d4u7oq
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/docs-tests.py

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 0.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `c32b3cdc3833` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_023128Z_docs_c32b3cd`
