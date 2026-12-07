# 2026-12-07_093906Z_runtime-latency_ce583c6 — LC-39 NEXUS_PREFILL_SUBCHUNK sweep 16/32/64/128 (no change, default 64 kept)

- **Date (UTC) / duration:** 2026-12-07T09:39:06Z / not recorded
- **Requested by / task or thread:** latency audit LC-39
- **Commit / branch / PR:** ce583c67 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Is another batched-prefill sub-chunk size faster than the default 64?

## How it was run

One release build of examples/latency_lab, LAT_ONLY=prefill LAT_TOKENS=1024, NEXUS_PREFILL_SUBCHUNK in 16/32/64/128 interleaved, 3 rounds, SmolLM2-135M and Qwen2.5-0.5B Q8_0, cloud 4 vCPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Median ms, 16/32/64/128: SmolLM2 5043/4890/4682/4654; Qwen 11533/12476/12756/12147. SmolLM2 favours larger chunks, Qwen smaller, and round-to-round spread (e.g. Qwen 32: 10548-13149) is larger than any gap.

passed 24, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No consistent winner, default 64 stays. Re-check on the 12-core PC in the full pass (larger L2/L3 may shift it).

## How to reproduce

bash sweep.sh (artifact) after cargo build --release -p nexus-runtime --example latency_lab

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/sweep.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sweep.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_093906Z_runtime-latency_ce583c6`
