# 2026-12-26_210034Z_runtime-nxdb-real-models_ee57a79 — Real-model tests (CAP-340, 358, 376, 382) on the merged NXDB branch

- **Date (UTC) / duration:** 2026-12-26T21:00:34Z / 951.3 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases
- **Commit / branch / PR:** ee57a796b6f732311553b05e4694da3151a3c73a / 603
- **Area / components under test:** runtime-nxdb-real-models (integration test)
- **Machine:** cloud container

## What was tested and why

The release-build real-model tests that CI runs, on the merged PR 603 branch. They were the 5 first-pass failures of run 2026-12-26_205823Z_runtime-nxdb-crates_6f734d6, which had no models.

## How it was run

Models fetched with scripts/real/fetch_models.py (pinned and hash-checked); hash-locked Python venv for the reference script, as in ci.yml. CPU only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 1, skipped 0 (tests); exit code 101; duration 951.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `ee57a796b6f7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_210034Z_runtime-nxdb-real-models_ee57a79`
