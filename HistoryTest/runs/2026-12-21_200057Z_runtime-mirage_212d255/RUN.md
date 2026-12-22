# 2026-12-21_200057Z_runtime-mirage_212d255 — Official Mirage engine offline by default, strict web route check

- **Date (UTC) / duration:** 2026-12-21T20:00:57Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 212d255f6b10c114af53fb2fdbc0d7a53498c9bb / not recorded
- **Area / components under test:** runtime-mirage (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

describe --engine both, missing-files error, route_check with EXPECT_OFFICIAL=ok.

## How it was run

Release build at 212d255f; the tester did not set HF_HUB_OFFLINE.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Works offline with no connection seen in 15 polls; an empty cache gives mirage-official-files-missing with its hint and downloads nothing; route check 9/9.

passed 11, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Follow-up of PC-MRG-1 and PC-MRG-6.

## How to reproduce

Check out commit `212d255f6b10` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg7b.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_200057Z_runtime-mirage_212d255`
