# 2026-12-13_141953Z_basalt-wave2_b1dc3c7 — Basalt wave 2: BSL-7 multi-input native K-quant kernels, BSL-6 worker pinning

- **Date (UTC) / duration:** 2026-12-13T14:19:53Z / not recorded
- **Requested by / task or thread:** thread: Plan Basalt speed optimizations
- **Commit / branch / PR:** b1dc3c75 / not recorded
- **Area / components under test:** basalt-wave2 (bench test)
- **Machine:** cloud container

## What was tested and why

BSL-7: decode each native Q4_K/Q6_K block once for up to 8 inputs; must be bit-identical and faster. BSL-6: opt-in pinning of pool workers one per physical core; must pin correctly and not hurt.

## How it was run

Kernel example bsl7_kmulti_bench; served A/B with NEXUS_KQUANT_MULTI=0 on Qwen2.5-Coder-1.5B Q4_K_M (results/bench7b.sh); batch identity test; affinity checked via /proc task Cpus_allowed_list and a 128-token bench.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Kernel 1.35-2.2x. Prompt (914 tokens) median 36.8 s vs 55.1 s (1.50x), replies identical. Batch identity holds on Q4_K_M. Affinity pins workers to CPUs 1-3; no speed change on the no-SMT cloud box. Details results/measurements.txt.

passed 4, failed 0, skipped not counted.

## Failures and analysis

Decode-with-drafting timing too noisy to call; native K path still slower than the default Q8_0 transcode on 4 vCPU.

## Verdict: pass

No reason recorded.

## How to reproduce

see results/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/bench7.sh`: result file
- `results/results/bench7b.sh`: result file
- `results/results/bsl7_ident.txt`: result file
- `results/results/measurements.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_141953Z_basalt-wave2_b1dc3c7`
