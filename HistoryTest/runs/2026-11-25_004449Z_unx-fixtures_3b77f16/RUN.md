# 2026-11-25_004449Z_unx-fixtures_3b77f16 — Header-only fetch of the UNX-DET-03 fixtures from pinned Hub revisions

- **Date (UTC) / duration:** 2026-11-25T00:44:49Z / 9.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3b77f16c0403cef1de7fc6de7b165a75b608fd3b / not recorded
- **Area / components under test:** unx-fixtures (other test)
- **Machine:** cloud container

## What was tested and why

scripts/unx-fetch-headers.py re-run to show the fixtures in tests/fixtures/unx-headers are reproducible from the pinned revisions

## How it was run

python3 -I scripts/unx-fetch-headers.py, then git diff on the fixture folder (expected: no change)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (packages); exit code 0; duration 9.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3b77f16c0403` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_004449Z_unx-fixtures_3b77f16`
