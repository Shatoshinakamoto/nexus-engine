# 2026-12-08_045303Z_fourth-mode-caps_7bd2bda — FM-V all TEST_FILES incl. Domain VII deep columns 2, 12, 13

- **Date (UTC) / duration:** 2026-12-08T04:53:03Z / 1182.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7bd2bda60f0e464074c912727c0874805db3b59a / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every FM-V TEST_FILES file in one run (real-model file with pinned models, --release); adds Domain VII deep-grid columns 2 (io_uring prefetch), 12 (Airlock interception) and 13 (512-D anchors), 120 ids.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1322, failed 0, skipped 0 (tests); exit code 0; duration 1182.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7bd2bda60f0e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_045303Z_fourth-mode-caps_7bd2bda`
