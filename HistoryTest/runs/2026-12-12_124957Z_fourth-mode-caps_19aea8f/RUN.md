# 2026-12-12_124957Z_fourth-mode-caps_19aea8f — Domain XII column-16 cells + GPU texture tests compile; cloud shows them ignored

- **Date (UTC) / duration:** 2026-12-12T12:49:57Z / 181.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 19aea8fe1452282464b344d907de8d106e00fc54 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

fourth_mode_xii_xiii_deep (75 cloud tests + 13 ignored GPU tests: 8 deep topic 4 cells, 5 column-16 cells) and fourth_mode_xii_xiii_profiles (12 cloud tests + 10 ignored GPU tests) after merging origin/main with the shared fourth_mode_gpu_coexec

## How it was run

bash /tmp/xii_run2.sh (cargo test, CARGO_INCREMENTAL=0, debug info off)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 87, failed 0, skipped 23 (tests); exit code 0; duration 181.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test fourth_mode_xii_xiii_deep; cargo test -p nexus-runtime --test fourth_mode_xii_xiii_profiles

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124957Z_fourth-mode-caps_19aea8f`
