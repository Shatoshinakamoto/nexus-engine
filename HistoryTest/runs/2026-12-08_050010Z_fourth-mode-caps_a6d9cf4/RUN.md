# 2026-12-08_050010Z_fourth-mode-caps_a6d9cf4 — FM-V evidence: every TEST_FILES entry incl. XI 405-440 + XIV 530/546/547/549/551/558

- **Date (UTC) / duration:** 2026-12-08T05:00:10Z / 190.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a6d9cf475cbdd17d85826a5013e4c391f0732e3a / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 122, failed 1, skipped 0 (tests); exit code 101; duration 190.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `a6d9cf475cbd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_050010Z_fourth-mode-caps_a6d9cf4`
