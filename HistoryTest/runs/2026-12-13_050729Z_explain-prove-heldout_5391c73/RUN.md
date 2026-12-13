# 2026-12-13_050729Z_explain-prove-heldout_5391c73 — NTI-108 ported --prove on the held-out NTI-74 commit

- **Date (UTC) / duration:** 2026-12-13T05:07:29Z / 471.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5391c73980bc8b7430ffdfc20cde0f8c19bd70e1 (plus uncommitted changes) / not recorded
- **Area / components under test:** explain-prove-heldout (eval test)
- **Machine:** cloud container

## What was tested and why

The ported nexus explain --prove (shared library outline) on the NTI-74 commit 1129b9a7 (never used to build or tune the prove code), one run per test suite with --prove-path limiting mutants to the code each command builds: checked + reached must be caught >= 90%, and the clone must be left with no edits

## How it was run

run5.sh: nexus explain 1129b9a7~1..HEAD --json --prove --test CMD --prove-path P --sample 6, for the crates suite and the claude-rust suite, in a real clone at 1129b9a7; then git status of the clone

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 471.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

clone nexus-engine at 1129b9a7 to /tmp/nti108/c74 and run bash run5.sh (in projects/input)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/r5/clone-status.txt`: other evidence
- `artifacts/r5/prove-nti74-crates.json`: other evidence
- `artifacts/r5/prove-nti74-desktop.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/run5.sh`: test project as it was given to the test
- `projects/input/unit.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_050729Z_explain-prove-heldout_5391c73`
