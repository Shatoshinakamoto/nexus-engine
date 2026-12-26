# 2026-12-22_180917Z_share_de5ce38 — Share and redaction crates, format check and documentation checks after joining main again (CSH-46, CSH-48, CSH-60)

- **Date (UTC) / duration:** 2026-12-22T18:09:17Z / 57.2 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** de5ce38c0dca011c63e05fdb2d5778a9e29e21d8 / main
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

Main changed the shared redaction rules while this work was finished, and the package maker cleans files with those rules. So both crates are tested again on the joined tree, together with the format check of the whole workspace and the documentation checks.

## How it was run

cargo fmt --check, cargo test of nexus-redact and nexus-share, coverage-audit.py --check, master-roadmap-check.py, docs-tests.py, verify-fourth-mode-checklist.py.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are in the summary; every step has to end with exit code 0.

passed 105, failed 0, skipped 0 (tests); exit code 0; duration 57.2 s.

## Failures and analysis

none expected; the first failing step stops the run.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

The command in command.txt from the repository root.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_180917Z_share_de5ce38`
