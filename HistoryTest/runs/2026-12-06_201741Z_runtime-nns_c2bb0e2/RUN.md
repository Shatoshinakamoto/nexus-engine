# 2026-12-06_201741Z_runtime-nns_c2bb0e2 — nexus-runtime run prints elastic counters (Granite, 2-bit sidecar)

- **Date (UTC) / duration:** 2026-12-06T20:17:41Z / not recorded
- **Requested by / task or thread:** NNS-9 counters
- **Commit / branch / PR:** c2bb0e29201e4a5e55791932cbaada06c4136103 / claude/nns9-counters-1796588256
- **Area / components under test:** runtime-nns (manual test)
- **Machine:** cloud container

## What was tested and why

The new counter line appears and is consistent.

## How it was run

NEXUS_NNS_ELASTIC=budget=1 NEXUS_NNS_ELASTIC_SIDECAR=<model>.q2a nexus-runtime run --prompt ... --max-tokens 8 granite4-tiny-q8.nexus

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Line printed: hot_runs=793 cold_runs=2567 sidecar_runs=2567 copies_built=0. Cold page cache made the first token 58 s.

passed 1, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c2bb0e29201e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cli-counters.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201741Z_runtime-nns_c2bb0e2`
