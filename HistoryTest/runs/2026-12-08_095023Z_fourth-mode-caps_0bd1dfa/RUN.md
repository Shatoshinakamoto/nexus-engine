# 2026-12-08_095023Z_fourth-mode-caps_0bd1dfa — Domain XIV batch 2b: layer tests with streaming exclusions and profile rows

- **Date (UTC) / duration:** 2026-12-08T09:50:23Z / 128.2 s
- **Requested by / task or thread:** thread Finish fourth-mode Domain XIV
- **Commit / branch / PR:** 0bd1dfa79463e2197b65c97ebe1afd23e5a86ec9 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Per-quality layer tests over 59 endpoints; profile rows 1801-1806,1808 / 1809,1811,1813,1814,1816 / 1833-1838,1840.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 128.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0bd1dfa79463` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_095023Z_fourth-mode-caps_0bd1dfa`
