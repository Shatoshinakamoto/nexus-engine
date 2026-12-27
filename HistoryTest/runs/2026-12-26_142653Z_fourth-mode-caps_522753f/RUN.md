# 2026-12-26_142653Z_fourth-mode-caps_522753f — Fourth mode: 42 developer-API rows (streamed-answer gates, cancel, proxy canary)

- **Date (UTC) / duration:** 2026-12-26T14:26:53Z / 590.2 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** 522753fb721950e84a6092b7ed8fa638a9352551 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

The test files that carry the new CAP ids, plus the other layer tests for regressions.

## How it was run

cargo test on each file, debug build, CARGO_INCREMENTAL=0.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 91, failed 0, skipped 0 (tests); exit code 0; duration 590.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `522753fb7219` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142653Z_fourth-mode-caps_522753f`
