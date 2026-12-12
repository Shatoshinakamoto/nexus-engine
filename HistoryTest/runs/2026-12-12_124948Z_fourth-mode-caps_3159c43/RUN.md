# 2026-12-12_124948Z_fourth-mode-caps_3159c43 — Domain VI: Noise stream SSM column + GPU cells ignored in cloud

- **Date (UTC) / duration:** 2026-12-12T12:49:48Z / 237.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3159c4337dedf55fba052579f346bc8bb1dcda28 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

fourth_mode_mesh_deep.rs: 118 tests, 5 GPU cells ignored

## How it was run

cargo test -p nexus-runtime --test fourth_mode_mesh_deep

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 118, failed 0, skipped 5 (tests); exit code 0; duration 237.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3159c4337ded` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124948Z_fourth-mode-caps_3159c43`
