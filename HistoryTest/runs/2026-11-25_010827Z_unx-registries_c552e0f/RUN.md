# 2026-11-25_010827Z_unx-registries_c552e0f — UNX-DET-05: P0 registry and specification tests

- **Date (UTC) / duration:** 2026-11-25T01:08:27Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c552e0fd4614be81cc91e42836daa95ff0b2ebdf / not recorded
- **Area / components under test:** unx-registries (unit test)
- **Machine:** cloud container

## What was tested and why

Registry and specification tests after the capability pack grew to 35 rules and registry/unx-rules-v1.json was added

## How it was run

pytest in the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_010827Z_unx-registries_c552e0f`
