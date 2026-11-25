# 2026-11-25_002532Z_nexus-detect_171ede9 — Workspace tests with the UNX-DET-07 Tag Record writer

- **Date (UTC) / duration:** 2026-11-25T00:25:32Z / 9.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 171ede95cec667e01cf4a0ee4db6e7763554e84b / not recorded
- **Area / components under test:** nexus-detect (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test for the whole workspace after adding nexus-detect record.rs (Tag Record writer, cache, overlay) and the metadata-only trust cap in rules.rs

## How it was run

cargo test --workspace on the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 311, failed 0, skipped 4 (tests); exit code 0; duration 9.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `171ede95cec6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_002532Z_nexus-detect_171ede9`
