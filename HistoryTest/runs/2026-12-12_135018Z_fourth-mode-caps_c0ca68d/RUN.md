# 2026-12-12_135018Z_fourth-mode-caps_c0ca68d — Domain XIV engine quality columns 6/8/14/16/17/19 (runtime grid) + layer regression

- **Date (UTC) / duration:** 2026-12-12T13:50:18Z / 314.1 s
- **Requested by / task or thread:** Finish XIV engine qualities
- **Commit / branch / PR:** c0ca68db541d7cc632078b0e47e3c518aa4cf8e3 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

New opt-in engine quality columns of the Domain XIV deep API grid on every runtime grid endpoint, plus the existing layer tests (runtime + proxy) to show nothing regressed.

## How it was run

cargo test (debug, no debuginfo) of the new test file and the shared layer test files (runtime + proxy).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 0 (tests); exit code 0; duration 314.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c0ca68db541d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_135018Z_fourth-mode-caps_c0ca68d`
