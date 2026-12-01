# 2026-12-01_015259Z_docs_01a72e2 — Docs checks after NNS-4 docs

- **Date (UTC) / duration:** 2026-12-01T01:52:59Z / 0.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 01a72e2fac95434686e0a979d664d9b1486286da / claude/project-thread-d4u7oq
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/docs-tests.py link, index and format checks

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 0.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `01a72e2fac95` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_015259Z_docs_01a72e2`
