# 2026-12-08_042051Z_fourth-mode-caps_863d20f — Fourth mode CAP evidence: all 32 TEST_FILES (Domain VI deep grid)

- **Date (UTC) / duration:** 2026-12-08T04:20:51Z / 269.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 863d20f910b6384b7117c0fb72b337b4869a2994 (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every test file in scripts/fourth_mode_cap_evidence.py TEST_FILES (32 files), one run; adds the Domain VI deep grid CAP-6861..7860 (5 mesh engines x 8 copies x 19-21 harness columns, 776 ids).

## How it was run

cargo test per test file, --test-threads=1, nexus-store sqlite tests with --features sqlite-nx, CARGO_INCREMENTAL=0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 198, failed 3, skipped 0 (tests); exit code 101; duration 269.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `863d20f910b6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_042051Z_fourth-mode-caps_863d20f`
