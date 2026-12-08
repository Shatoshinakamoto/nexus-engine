# 2026-12-08_062400Z_unx-run11-realtime-unit_c1fa30b — UNX-RUN-11 realtime channel unit + HTTP tests

- **Date (UTC) / duration:** 2026-12-08T06:24:00Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** c1fa30b84630b5a860b3ad27339b18a350fe975f / not recorded
- **Area / components under test:** unx-run11-realtime-unit (unit test)
- **Machine:** cloud container

## What was tested and why

realtime_ws unit tests (sentence split, chunk bounds, settings range checks, input buffer), realtime state machine, run11/api09 HTTP tests, api_surface, speech_transcribe, ogec_speech

## How it was run

cargo test --release -p nexus-runtime --lib -- realtime api_surface speech_transcribe ogec_speech (CARGO_PROFILE_*_DEBUG=0)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

22 passed, 0 failed (first try had 1 failure: the unit test used 'AAA=' which decodes to an even 2 bytes; fixed to 'AA==')

passed 22, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

all pass

## How to reproduce

same command

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rt_unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_062400Z_unx-run11-realtime-unit_c1fa30b`
