# 2026-11-25_010827Z_unx-fixtures_c552e0f — UNX-DET-05: header fixture fetch, 28 sources

- **Date (UTC) / duration:** 2026-11-25T01:08:27Z / 14.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c552e0fd4614be81cc91e42836daa95ff0b2ebdf (plus uncommitted changes) / not recorded
- **Area / components under test:** unx-fixtures (integration test)
- **Machine:** cloud container

## What was tested and why

Re-fetch of all 28 pinned header-only fixtures, 12 of them new

## How it was run

python3 -I scripts/unx-fetch-headers.py, then git diff on the fixture folder

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 28, failed 0, skipped 0 (packages); exit code 0; duration 14.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_010827Z_unx-fixtures_c552e0f`
