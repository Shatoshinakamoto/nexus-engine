# 2026-12-07_231142Z_docs_edebc8b — Docs tests after the catdb / .dbrt desktop docs

- **Date (UTC) / duration:** 2026-12-07T23:11:42Z / 1.1 s
- **Requested by / task or thread:** thread: Add .dbrt database model format to desktop
- **Commit / branch / PR:** edebc8b89e352eb9fc22910d56354e10606f6af7 / not recorded
- **Area / components under test:** docs (scan test)
- **Machine:** cloud container

## What was tested and why

Seven-section feature page, command/config docs, links and index, master roadmap index check after adding catdb-context.md, nexus-catdb.md, catdb-json.md.

## How it was run

python3 scripts/docs-tests.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 1.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Check out commit `edebc8b89e35` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_231142Z_docs_edebc8b`
