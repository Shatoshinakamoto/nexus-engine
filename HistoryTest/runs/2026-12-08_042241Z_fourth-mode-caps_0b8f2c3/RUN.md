# 2026-12-08_042241Z_fourth-mode-caps_0b8f2c3 — FM-V all TEST_FILES incl. Domain VII telemetry rows and deep grid

- **Date (UTC) / duration:** 2026-12-08T04:22:41Z / 1315.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0b8f2c36e49fb3a16cfaad3b95c42a5f6ae2611e / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every FM-V TEST_FILES file in one run (real-model file with pinned models from scripts/real/fetch_models.py, --release); adds Domain VII telemetry rows CAP-1286..1293 and deep grid CAP-7861..8860.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1151, failed 0, skipped 0 (tests); exit code 0; duration 1315.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0b8f2c36e49f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_042241Z_fourth-mode-caps_0b8f2c3`
