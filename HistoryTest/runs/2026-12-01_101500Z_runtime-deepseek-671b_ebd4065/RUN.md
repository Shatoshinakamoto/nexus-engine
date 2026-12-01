# 2026-12-01_101500Z_runtime-deepseek-671b_ebd4065 — 671B prefill profile: disk page faults, not compute, limit both paths

- **Date (UTC) / duration:** 2026-12-01T10:15:00Z / not recorded
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-4 batched MLA/MoE prefill)
- **Commit / branch / PR:** ebd4065ceb1aa0fccdedf650fc8e921d7f6da378 / not recorded
- **Area / components under test:** runtime-deepseek-671b (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Where the 671B prefill time goes, token by token vs batched, with the NEXUS_LAYER_PROFILE counters, CPU and disk-read sampling.

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Token by token 197 s and 176 s to the first token, batched 260 s. Routed experts take 70-75 % of the time in all runs. CPU 6-8 % of 24 cores, disk reads about 0.9 GB/s (an NVMe that reads several times faster). Batching halves the expert passes (4140 vs 8352) but reads as many bytes (185 GB vs 155-174 GB), and has near-idle stretches (1-2 % CPU, about 150 MB/s) that token by token does not.

passed 3, failed 0, skipped not counted.

## Failures and analysis

Batched prefill 1.3-1.5x slower than token by token on this model. Analysis: page-fault bound with a shallow read queue; next step a parallel page-in prefetch (commit 169dfa6).

## Verdict: partial

Diagnostic run; it found the cause but batched is still slower.

## How to reproduce

Check out commit `ebd4065ceb1a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc_profile.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101500Z_runtime-deepseek-671b_ebd4065`
