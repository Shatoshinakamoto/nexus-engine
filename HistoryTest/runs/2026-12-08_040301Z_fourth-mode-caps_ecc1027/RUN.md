# 2026-12-08_040301Z_fourth-mode-caps_ecc1027 — Fourth mode CAP contracts: XII-XIII deep-expansion rows

- **Date (UTC) / duration:** 2026-12-08T04:03:01Z / 775.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ecc102708a4258fecfa4e423704a5b843c1b8214 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every FM-V contract test file; XII-XIII deep rows: 9 engines x 8 copies x 23 quality columns on the shared deep-grid harness plus Airlock, anchor and telemetry column checks

## How it was run

cargo test per TEST_FILES entry, --test-threads=1, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 822, failed 0, skipped 0 (tests); exit code 0; duration 775.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ecc102708a42` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_040301Z_fourth-mode-caps_ecc1027`
