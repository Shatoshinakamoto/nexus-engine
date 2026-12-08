# 2026-12-08_032219Z_fourth-mode-caps_0dc315f — Fourth mode CAP contracts: XII-XIII remaining base rows

- **Date (UTC) / duration:** 2026-12-08T03:22:19Z / 275.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0dc315f2e3853b051657965a3c4aea606f513fb2 (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every FM-V contract test file; adds tests/fourth_mode_xii_xiii_more.rs (XIII advisors 503/504/506/514/520 + 484 cancel-safety; XII 446/448/451/461/463/465/467/469/473/477/478/480)

## How it was run

cargo test per TEST_FILES entry, --test-threads=1, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 516, failed 0, skipped 0 (tests); exit code 0; duration 275.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0dc315f2e385` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_032219Z_fourth-mode-caps_0dc315f`
