# 2026-12-22_065229Z_share_8dc9a0d — CSH-26 dataset kind (off by default)

- **Date (UTC) / duration:** 2026-12-22T06:52:29Z / 13.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 8dc9a0def990a34e450587ae9900f98620e22256 / not recorded
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-share dataset.rs: switch, JSONL/CSV/TSV + datasheet, PII screen, compat block; licence rules for datasets; CSH-22 CLI check repeated

## How it was run

cargo test/clippy/fmt for nexus-share + CLI check scripts on synthetic data

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 69, failed 0, skipped 0 (tests); exit code 0; duration 13.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/csh22/run26.sh (script text in NOTES)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_065229Z_share_8dc9a0d`
