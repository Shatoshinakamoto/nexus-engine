# 2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e — NNS-10 persistent matvec pool vs scoped threads: speed and identical greedy output

- **Date (UTC) / duration:** 2026-12-02T01:09:59Z / not recorded
- **Requested by / task or thread:** NNS-10 fast paths
- **Commit / branch / PR:** d71fe0e9 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-pool-real (eval test)
- **Machine:** cloud container

## What was tested and why

Whether running row-sharded matvecs on a persistent worker pool (default) instead of starting scoped threads per matvec (NEXUS_MATVEC_POOL=0) changes speed, and that greedy output stays identical.

## How it was run

Cloud container, 4 vCPU, release build, NEXUS_MATVEC_THREADS default (4). Qwen2.5 0.5B Instruct Q8_0 and Phi-4-mini Q8_0 .nexus (container-local, not committed). Fixed prompt, greedy, up to 128 tokens, SpecOptions off. Three rounds alternating pool on/off per process; Qwen also with NEXUS_NNS_GATE=sffn=0.75. Test tests/nns_matvec_pool_real.rs. A microbenchmark measured about 90 us per 4-thread std::thread::scope on this machine.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

dense phi4mini-q8.nexus: identical=True runs=3+3 tokens=101 decode median ms/token pool 403.3 vs scoped 416.6 (-3.2%), prefill 1.84 vs 1.81 s; all on [398.1, 412.2, 403.3] off [405.6, 423.2, 416.6]
dense qwen05-q8.nexus: identical=True runs=3+3 tokens=128 decode median ms/token pool 62.4 vs scoped 63.9 (-2.2%), prefill 0.33 vs 0.30 s; all on [64.7, 62.4, 61.4] off [63.9, 59.5, 64.4]
sffn=0.75 qwen05-q8.nexus: identical=True runs=3+3 tokens=128 decode median ms/token pool 51.9 vs scoped 55.2 (-6.0%), prefill 2.00 vs 2.00 s; all on [51.9, 47.1, 53.5] off [54.4, 55.7, 55.2]

passed 12, failed 0, skipped not counted.

## Failures and analysis

none; timings are noisy (shared cloud CPU), the gains are small

## Verdict: pass

No reason recorded.

## How to reproduce

for p in 1 0; do NEXUS_MATVEC_POOL=$p NEXUS_NNS_POOL_MODELS=<qwen05-q8.nexus>,<phi4mini-q8.nexus> cargo test --release -p nexus-runtime --test nns_matvec_pool_real -- --nocapture; done

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/all.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e`
