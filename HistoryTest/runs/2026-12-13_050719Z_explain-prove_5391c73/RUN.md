# 2026-12-13_050719Z_explain-prove_5391c73 — NTI-108 prove the marks: claude-rust unit and bridge tests

- **Date (UTC) / duration:** 2026-12-13T05:07:19Z / 1.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5391c73980bc8b7430ffdfc20cde0f8c19bd70e1 / not recorded
- **Area / components under test:** explain-prove (unit test)
- **Machine:** cloud container

## What was tested and why

explain_prove (6 tests incl. a real scratch crate proved and restored, dirty folder and HEAD~1 refused), explain_diff tests, and the Develop bridge test (model refused even in Bypass, missing range/test refused, declined dialog runs nothing, dirty folder refused after approval with the file unchanged)

## How it was run

cargo test -p claude-rust-core --lib -- explain develop_checks

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 0 (tests); exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash unit.sh (in projects/input)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/run5.sh`: test project as it was given to the test
- `projects/input/unit.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_050719Z_explain-prove_5391c73`
