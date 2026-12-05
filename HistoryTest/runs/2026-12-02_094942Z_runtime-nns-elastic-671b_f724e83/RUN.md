# 2026-12-02_094942Z_runtime-nns-elastic-671b_f724e83 — DeepSeek 671B on the owner's PC: elastic off vs 2-bit sidecar at 40 and 8 GiB

- **Date (UTC) / duration:** 2026-12-02T09:49:42Z / 1080.0 s
- **Requested by / task or thread:** Neuro-Synaptic runtime (NNS-9 part 2, 671B timing)
- **Commit / branch / PR:** f724e835 / 463
- **Area / components under test:** runtime-nns-elastic-671b (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether cold experts read from the 2-bit Q2A sidecar make the 671B faster from disk, and whether the Windows page release (PR #463) keeps the working set down.

## How it was run

Remote Control on the PC, release build at f724e835 on A:, sidecar A:\nexus-tests\nns9-sidecar\ds671b.q2a (built and verified in run 2026-12-02_071500Z). run-all.ps1 -Steps a,b,c: a elastic off; b NEXUS_NNS_ELASTIC=budget=40 + NEXUS_NNS_ELASTIC_SIDECAR; c budget=8 + sidecar. Same prompt, 8-token limit, token by token, no prefetch, 40 GB private / 1500 s limits. Raw logs stay on the PC; numbers are as the PC session reported them.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Off: first token 164.5 s, total 385.3 s, decode ~0.029 tok/s, ~188 GB read. 40 GiB + sidecar: 240.7 s, 342.6 s, ~0.067 tok/s, ~113 GB read. 8 GiB + sidecar: 236.6 s, 343.7 s, ~0.062 tok/s, ~66 GB read. Same answer in all three (The capital of France is Paris.). Peak working set 79.8 / 81.9 / 81.9 GB; private memory 1.9 / 2.3 / 2.3 GB.

passed 3, failed 0, skipped not counted; duration 1080.0 s.

## Failures and analysis

Sidecar runs decode about 2.2x faster and read 40-65 % less, but the first token comes ~72 s later and the working set still reaches ~82 GB, so the Windows page release (PR #463) did not keep it down in these runs (the pages are file-backed and reclaimable; nothing ran short). One timing caveat: another project's cargo test ran during run a, which also went first with a cold page cache.

## Verdict: partial

Answers identical and decoding faster with less disk read; slower first token and the working-set goal not met.

## How to reproduce

On the PC: A:\nexus-tests\nns9-sidecar\results\run-all.ps1 -Steps a,b,c with the f724e835 build and the existing sidecar.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_094942Z_runtime-nns-elastic-671b_f724e83`
