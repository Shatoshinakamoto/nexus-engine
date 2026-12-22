# 2026-12-22_150519Z_docs_32373e0 — Docs and site checks after two changes to the external IDE contract draft (FQK-43)

- **Date (UTC) / duration:** 2026-12-22T15:05:19Z / 44.0 s
- **Requested by / task or thread:** FocusQueue and Kairos concepts thread (cloud)
- **Commit / branch / PR:** 32373e0e44e60cc54d3cf80326fecfb1781d7eb3 / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

The draft contract page got a rule for interrupted agents and one more line in the test list for the IDE side. Checks that the documents, the docs tests and the rebuilt site still pass.

## How it was run

Roadmap inventory check, docs-tests.py, coverage-audit.py --check and the site checker, in the repository folder. Docs only: no program was built or run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 44.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `32373e0e44e6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_150519Z_docs_32373e0`
