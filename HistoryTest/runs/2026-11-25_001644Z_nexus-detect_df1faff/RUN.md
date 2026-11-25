# 2026-11-25_001644Z_nexus-detect_df1faff — Workspace tests with the UNX-DET-04 rule engine

- **Date (UTC) / duration:** 2026-11-25T00:16:44Z / 8.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** df1faff54abe58ea0c52b4a589a53785853959af / not recorded
- **Area / components under test:** nexus-detect (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test for the whole workspace after adding nexus-detect rules.rs (declarative rule engine, caps, linear-time regex, trust lowering)

## How it was run

cargo test --workspace on the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 301, failed 0, skipped 4 (tests); exit code 0; duration 8.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `df1faff54abe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_001644Z_nexus-detect_df1faff`
