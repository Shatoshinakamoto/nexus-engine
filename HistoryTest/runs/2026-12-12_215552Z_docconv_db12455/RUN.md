# 2026-12-12_215552Z_docconv_db12455 — NTI-72 repair unit tests + NTI-45/NTI-71 docconv integration tests

- **Date (UTC) / duration:** 2026-12-12T21:55:52Z / 9.0 s
- **Requested by / task or thread:** NTI-72 thread
- **Commit / branch / PR:** db124555eeede13fc7a2b939bb75c10cdf308638 / not recorded
- **Area / components under test:** docconv (unit test)
- **Machine:** cloud container

## What was tested and why

pdf_table_repair unit tests (incl. 20,000-input fuzz: no panic, no word lost) and the docconv/catdb integration tests after the converter id change

## How it was run

cargo test -p nexus-runtime --features docconv --lib pdf_table_repair; --test nti45_docconv; --test nti71_documents_in_catdb

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 9.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `db124555eeed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215552Z_docconv_db12455`
