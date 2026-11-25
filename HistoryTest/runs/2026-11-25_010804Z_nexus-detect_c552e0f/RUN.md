# 2026-11-25_010804Z_nexus-detect_c552e0f — UNX-DET-05 rule pack v1: workspace tests

- **Date (UTC) / duration:** 2026-11-25T01:08:04Z / 22.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c552e0fd4614be81cc91e42836daa95ff0b2ebdf / not recorded
- **Area / components under test:** nexus-detect (unit test)
- **Machine:** cloud container

## What was tested and why

Full workspace tests after adding the rule pack v1, 24 new capability rules, the built-in tagger and 12 new real header fixtures; includes the accuracy test against page 04 section 12

## How it was run

cargo test --workspace -- --nocapture in the cloud container, so the accuracy report lines are in the log

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 342, failed 0, skipped 4 (tests); exit code 0; duration 22.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c552e0fd4614` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_010804Z_nexus-detect_c552e0f`
