# 2026-12-14_045120Z_batching-cancel-nti131-unit_30f5ce9 — NTI-131 unit and integration tests (re-run after the counter fix)

- **Date (UTC) / duration:** 2026-12-14T04:51:20Z / 377.3 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 30f5ce92af8bf00dfd5e65a087bcdb1e7a89627a (plus uncommitted changes) / not recorded
- **Area / components under test:** batching-cancel-nti131-unit (unit test)
- **Machine:** cloud container

## What was tested and why

cube_inject x8 (incl. batched_request_stops_when_its_client_is_gone) and lib batch/serving tests incl. a_queued_request_can_be_withdrawn_but_not_a_running_one.

## How it was run

cargo test --release -p nexus-runtime --test cube_inject (x8); cargo test --release -p nexus-runtime --lib -- batch serving

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 82, failed 0, skipped 1 (tests); exit code 0; duration 377.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

same

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_045120Z_batching-cancel-nti131-unit_30f5ce9`
