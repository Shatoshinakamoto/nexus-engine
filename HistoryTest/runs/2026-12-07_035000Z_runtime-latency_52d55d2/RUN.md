# 2026-12-07_035000Z_runtime-latency_52d55d2 — LAT-9 MLA heads on the matvec pool vs scoped threads (synthetic DeepSeek-V2)

- **Date (UTC) / duration:** 2026-12-07T03:50:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 52d55d227b230a12ef35c07d2d56b14b8a0ef51f / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Per-token decode cost at 256-512 context on the 2-layer synthetic fixture, NEXUS_MLA_POOL on/off, 3 interleaved rounds; logits hash must match

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `52d55d227b23` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mla.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_035000Z_runtime-latency_52d55d2`
