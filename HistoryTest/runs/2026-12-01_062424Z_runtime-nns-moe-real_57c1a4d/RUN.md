# 2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d — NNS-2: sffn / sdown gate inside MoE experts on Granite 4.0 H Tiny (Q8_0)

- **Date (UTC) / duration:** 2026-12-01T06:24:24Z / 0.0 s
- **Requested by / task or thread:** NNS-2
- **Commit / branch / PR:** 57c1a4de / not recorded
- **Area / components under test:** runtime-nns-moe-real (eval test)
- **Machine:** cloud container

## What was tested and why

Quality and speed of the Neuro-Synaptic gate once it reaches the routed experts and the shared expert of a real MoE model.

## How it was run

Model: ibm-granite/granite-4.0-h-tiny-GGUF granite-4.0-h-tiny-Q4_K_M.gguf (Apache-2.0, fetched with scripts/real/fetch_models.py), compiled with nexus-ollama compile --policy q8_0 (7.4 GB .nexus, not archived). Perplexity over the 199-token held-out passage in tests/nns_moe.rs, token by token; each gated setting runs once untimed first so the sparse expert copies are built outside the timing. 4 vCPU cloud, nothing else running. Commit 57c1a4de.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off 10.79 ppl, 302 ms/token; sffn=0.75 10.68, 293 ms; sffn=0.6 11.49, 277 ms; sffn=0.5 11.30, 291 ms; sdown=0.5 11.02, 305 ms. Sparse copies held about 5.1 to 5.3 GiB (under the 6 GiB cap).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

Quality holds better than on dense models (+2 to +6 % at keep 0.5 to 0.6), but speed barely changes (0 to 8 %, within noise for one pass) while the copies cost about 5 GiB of RAM. The experts are small and this hybrid model spends much of its time outside the FFNs, so the gate is not worth turning on here.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

NEXUS_NNS_MOE_MODEL=<granite4-tiny-q8.nexus> cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/moe1.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/moe1.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d`
