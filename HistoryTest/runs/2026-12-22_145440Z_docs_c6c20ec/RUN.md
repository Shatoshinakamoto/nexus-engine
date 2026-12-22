# 2026-12-22_145440Z_docs_c6c20ec — Docs and site checks for the external IDE contract draft (FQK-43)

- **Date (UTC) / duration:** 2026-12-22T14:54:40Z / 37.3 s
- **Requested by / task or thread:** FocusQueue and Kairos concepts thread (cloud)
- **Commit / branch / PR:** c6c20ec549720a7560314ca5ef383144b24fbfe2 / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

A new draft page (docs/files/external-ide-contract.md), section 4.7 and row FQK-43 of the FocusQueue and Kairos-IDE plan, the updated letter to the author, two index rows and the changelog. Checks that every document is reachable, that the docs tests pass, that the site is built from the same text and that its links and privacy patterns are clean. Two rounds of AI review (42 and 34 points) came before; they are not part of this run.

## How it was run

Roadmap inventory check, docs-tests.py, coverage-audit.py --check and the site checker, in the repository folder. Docs only: no program was built or run, and nothing in the contract is implemented.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 37.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c6c20ec54972` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_145440Z_docs_c6c20ec`
