# 2026-12-02_063600Z_runtime-nns-elastic-real_6895482 — Granite 4 Tiny: 2-bit expert copies and the on-disk Q2A sidecar vs 4-bit copies

- **Date (UTC) / duration:** 2026-12-02T06:36:00Z / 780.0 s
- **Requested by / task or thread:** Neuro-Synaptic runtime (NNS-9 part 2: 2-bit expert copies and sidecar)
- **Commit / branch / PR:** 6895482d / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-elastic-real (eval test)
- **Machine:** cloud container

## What was tested and why

Whether 2-bit (Q2A) copies of cold MoE experts, built in RAM or read from the new on-disk sidecar, keep quality and cut time and memory, before using them for the 671B on the owner's PC. Also exercises nexus-runtime elastic sidecar and elastic verify on a real model.

## How it was run

Model granite4-tiny-q8.nexus (Granite 4.0 H Tiny, Q8_0, 7.4 GB; not in the repo). 1) nexus-runtime elastic sidecar --model <m> --out <m>.q2a. 2) nexus-runtime elastic verify. 3) One process per setting of nns_moe::real_moe_model_elastic_row (WikiText perplexity, 2,048-token cap): budget=2 (4-bit RAM copies), budget=2,bits=2 (2-bit RAM copies), budget=2 + NEXUS_NNS_ELASTIC_SIDECAR, budget=0.001 + sidecar (every expert cold), budget=4 + sidecar. Baseline off from run 2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910 (same model, same test). Code at commit 6895482d (working tree identical to it during the runs; the later commit only adds type aliases).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Sidecar build: 2,560 experts, 6.42 GB of Q8_0 expert bytes to 2.26 GB, 35 s conversion (167 s wall with model load and digest check). Verify: ok, 0 damaged. Off (earlier run): ppl 10.794, 262 ms/token, 7.1 GB resident. budget=2, 4-bit RAM copies: ppl 10.911 (+1.1 %), 574 ms/token, 3,257 MiB at end, 5,623 copies built, 4,814 evicted. budget=2, 2-bit RAM copies: ppl 11.868 (+9.9 %), 1,016 ms/token, 3,296 MiB. budget=2 + sidecar: ppl 11.868 (identical to the 2-bit RAM copies), 348 ms/token, 3,817 MiB, 0 copies built. budget=0.001 + sidecar (all cold): ppl 13.248 (+22.7 %), 437 ms/token, 2,770 MiB. budget=4 + sidecar: ppl 11.286 (+4.6 %), 319 ms/token, 4,545 MiB. Load peak 7.1 GB in every row.

passed 7, failed 0, skipped not counted; duration 780.0 s.

## Failures and analysis

No failures. Quality: 2-bit experts cost much more than 4-bit (+9.9 % vs +1.1 % at 2 GiB) on this Q8_0 model. The sidecar is the fastest elastic mode (348 vs 574 ms/token at 2 GiB) because nothing is rebuilt, but still slower than off here, where the whole model fits RAM. The 671B case (experts larger than RAM, disk-bound) is not measured by this run.

## Verdict: partial

The sidecar works and matches RAM 2-bit copies exactly, verify passes, memory follows the budget; but the 2-bit quality cost is large on Granite, so it is only worth it where reads dominate (the 671B).

## How to reproduce

Build commit 6895482d in release, then: nexus-runtime elastic sidecar --model <granite4-tiny-q8.nexus>; nexus-runtime elastic verify --model <same>; for each setting: NEXUS_NNS_ELASTIC=<setting> NEXUS_NNS_ELASTIC_SIDECAR=<sidecar or empty> NEXUS_NNS_ELASTIC_MODEL=<model> cargo test --release -p nexus-runtime --test nns_moe real_moe_model_elastic_row -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/b0side.log`: log of the run
- `logs/b2bits2.log`: log of the run
- `logs/b2bits4.log`: log of the run
- `logs/b2side.log`: log of the run
- `logs/b4side.log`: log of the run
- `logs/build.log`: log of the run
- `logs/verify.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/granite-elastic.jsonl`: result file
- `results/res/sidecar-build.json`: result file
- `results/res/sidecar-verify.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_063600Z_runtime-nns-elastic-real_6895482`
