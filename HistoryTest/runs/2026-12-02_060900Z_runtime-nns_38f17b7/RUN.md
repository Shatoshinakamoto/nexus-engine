# 2026-12-02_060900Z_runtime-nns_38f17b7 — NNS-9 RAM-held expert fix: regression test fails without the fix

- **Date (UTC) / duration:** 2026-12-02T06:09:00Z / 60.0 s
- **Requested by / task or thread:** NNS-9
- **Commit / branch / PR:** 38f17b78 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Does elastic precision advise MADV_DONTNEED on experts held in RAM (direct load, everything transcoded)? It must not.

## How it was run

nns_moe::elastic_precision_never_drops_ram_held_experts run with engine.rs reverted to the merged NNS-9 code (git stash of engine.rs only).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Failed as expected: released_bytes 12,288 on RAM-held experts (the bug).

passed 0, failed 1, skipped not counted; duration 60.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `38f17b78` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ramfix_before.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_060900Z_runtime-nns_38f17b7`
