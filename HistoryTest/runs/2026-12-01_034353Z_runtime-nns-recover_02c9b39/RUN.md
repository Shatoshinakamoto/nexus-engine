# 2026-12-01_034353Z_runtime-nns-recover_02c9b39 — NNS-1d and NNS-6 synthetic tests on the merge head

- **Date (UTC) / duration:** 2026-12-01T03:43:53Z / 0.5 s
- **Requested by / task or thread:** NNS-1d
- **Commit / branch / PR:** 02c9b398b17d5e9dd734c697a31cf279e128dbd0 / not recorded
- **Area / components under test:** runtime-nns-recover (unit test)
- **Machine:** cloud container

## What was tested and why

Re-run of the NNS-1d and .nxn synthetic tests after merging main into the branch.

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

Check out commit `02c9b398b17d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_034353Z_runtime-nns-recover_02c9b39`
