# 2026-12-01_040218Z_runtime-nns-recover_02e902f — NNS-1d and NNS-6 synthetic tests on the second merge head

- **Date (UTC) / duration:** 2026-12-01T04:02:18Z / 0.5 s
- **Requested by / task or thread:** NNS-1d
- **Commit / branch / PR:** 02e902fa97594df9333c990e668879068b8ec456 / not recorded
- **Area / components under test:** runtime-nns-recover (unit test)
- **Machine:** cloud container

## What was tested and why

Re-run after merging main into the branch a second time, before merging PR #389.

## How it was run

cargo test --release -p nexus-runtime --test nns_recover --test nns_nxn

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `02e902fa9759` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_040218Z_runtime-nns-recover_02e902f`
