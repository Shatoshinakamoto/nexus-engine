# 2026-12-07_051120Z_docs_a45200b — docs tests after the coordinator pages

- **Date (UTC) / duration:** 2026-12-07T05:11:20Z / 0.9 s
- **Requested by / task or thread:** Build coordinator workflows into NEXUS (CWF-13)
- **Commit / branch / PR:** a45200b562c5f20cdb47d5484e3127035b96ef4c / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/docs-tests.py after adding the coordinator roadmap row and fixing the coord-store link. Two failures are pre-existing (they also fail on the parent commit: master_roadmap_index_check 73 -> 71 problems, docs_features_seven_sections).

## How it was run

python3 scripts/docs-tests.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 2, skipped 0 (packages); exit code 1; duration 0.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `a45200b562c5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_051120Z_docs_a45200b`
