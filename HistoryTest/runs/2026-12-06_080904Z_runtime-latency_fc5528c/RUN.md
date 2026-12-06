# 2026-12-06_080904Z_runtime-latency_fc5528c — LAT-12: latency_lab on the owner's PC, base 6318e3e1 vs main fc5528c6 (spin pool) vs main with rayon, SmolLM2 135M and Q

- **Date (UTC) / duration:** 2026-12-06T08:09:04Z / not recorded
- **Requested by / task or thread:** thread: latency audit (LAT-12 PC run)
- **Commit / branch / PR:** fc5528c6 / claude/project-thread-dv1a3z (test harness at fc5528c6)
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Windows confirmation of the LAT-1..6 fast paths (spinning pool, head-split and AVX2 attention, top-k sampler, BPE ranks): latency and identical tokens on the owner's PC, plus the runtime and kernel lib tests.

## How it was run

examples/latency_lab.rs from fc5528c6 in both trees (base copy calls body() instead of matvec_pool::install_for_lab). Release builds in separate target dirs, then sequential runs, 3 reps, medians: base, new, new with NEXUS_MATVEC_POOL=rayon; LAT_ONLY=pool for base and new. Models from scripts/real/fetch_models.py (SmolLM2-135M-Instruct-Q8_0, qwen2.5-0.5b-instruct-q8_0). CPU only, no GPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Identical token ids on every row and identical tokenizer hashes across base, new and rayon. SmolLM2: decode short 103.6 -> 158.7 tok/s, long 37.1 -> 80.3, sampled 85.2 -> 136.2, prefill 1,578 tok 13.95 -> 3.74 s. Qwen 0.5B: decode short 38.6 -> 52.1, long 24.9 -> 43.1, sampled 30.8 -> 48.3, prefill 1,579 tok 15.99 -> 6.99 s. Rayon sits between. Pool dispatch 9.5/35.4/42.5 us -> 2.3/1.5/1.9 us (0/20/200 us gaps). Lib tests: 916 + 52 passed, 0 failed.

passed 968, failed 0, skipped 5.

## Failures and analysis

None. The base SmolLM2 run overlapped with read-only source-audit agents (light file reads), so its numbers may be slightly low.

## Verdict: pass

Same tokens everywhere and the cloud speed-ups repeat on Windows.

## How to reproduce

python -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf smollm2-135m-instruct-gguf; build both trees; run artifacts/lat12_run.ps1

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/lat12_run.ps1`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/base-smollm2-135m.err`: log of the run
- `logs/new-qwen2.5-0.5b.err`: log of the run
- `logs/tests-new.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/base-pool.json`: result file
- `results/base-qwen2.5-0.5b.json`: result file
- `results/base-smollm2-135m.json`: result file
- `results/new-pool.json`: result file
- `results/new-qwen2.5-0.5b.json`: result file
- `results/new-smollm2-135m.json`: result file
- `results/newrayon-qwen2.5-0.5b.json`: result file
- `results/newrayon-smollm2-135m.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_080904Z_runtime-latency_fc5528c`
