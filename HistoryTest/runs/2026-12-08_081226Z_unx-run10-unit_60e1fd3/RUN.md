# 2026-12-08_081226Z_unx-run10-unit_60e1fd3 — RUN-10 video generation unit tests

- **Date (UTC) / duration:** 2026-12-08T08:12:26Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 60e1fd3688e2e108d955397a5093babfd5ce814f / not recorded
- **Area / components under test:** unx-run10-unit (unit test)
- **Machine:** cloud container

## What was tested and why

video_zero limits, translation/reflection, GIF encode + provenance mark round trip through the video reader, truncated-GIF refusal; media_provenance and media_output_registry (no regressions from the GIF format); jobs run08 (render output ids).

## How it was run

cargo test --release -p nexus-runtime --lib -- video_zero video_produce media_provenance media_output_registry sd_blocks jobs::

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

19 passed, 0 failed.

passed 19, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All selected tests passed.

## How to reproduce

CARGO_PROFILE_RELEASE_DEBUG=0 cargo test --release -p nexus-runtime --lib -- video_zero video_produce media_provenance media_output_registry sd_blocks jobs::

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/vg_unit_clean.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_081226Z_unx-run10-unit_60e1fd3`
