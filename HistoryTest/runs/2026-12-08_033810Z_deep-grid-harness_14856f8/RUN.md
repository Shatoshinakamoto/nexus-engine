# 2026-12-08_033810Z_deep-grid-harness_14856f8 — Fourth mode deep-grid harness self-tests (after scanner-safe fixture change)

- **Date (UTC) / duration:** 2026-12-08T03:38:10Z / 63.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 14856f85d273b53df29acf167f2f98a56a9ce8cd / not recorded
- **Area / components under test:** deep-grid-harness (unit test)
- **Machine:** cloud container

## What was tested and why

Same as previous harness run, after building the scrubber's fake credentials at runtime

## How it was run

cargo test (2 integration + 3 unit tests)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 63.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test fourth_mode_deep_grid_harness -- --test-threads=1 && cargo test -p nexus-runtime --lib fourth_mode_deep_grid -- --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_033810Z_deep-grid-harness_14856f8`
