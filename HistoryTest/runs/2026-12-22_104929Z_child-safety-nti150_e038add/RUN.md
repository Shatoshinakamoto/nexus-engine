# 2026-12-22_104929Z_child-safety-nti150_e038add — Broad child-safety screen: German Kind only with German context

- **Date (UTC) / duration:** 2026-12-22T10:49:29Z / 176.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** e038add3d676fe25407afcb1b41c224a5ad4afc4 / not recorded
- **Area / components under test:** child-safety-nti150 (unit test)
- **Machine:** cloud container

## What was tested and why

NTI-150: the switchable broad screen no longer treats English 'kind' as a minor word; German 'Kind' still counts next to a German neighbour word or in German text. The locked core is unchanged (it never used 'kind').

## How it was run

cargo test -p nexus-runtime --lib media_ (detector, content gate and media rule tests)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 75, failed 0, skipped 1 (tests); exit code 0; duration 176.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p nexus-runtime --lib media_

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_104929Z_child-safety-nti150_e038add`
