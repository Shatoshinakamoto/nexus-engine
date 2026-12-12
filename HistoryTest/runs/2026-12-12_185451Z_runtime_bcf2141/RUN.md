# 2026-12-12_185451Z_runtime_bcf2141 — NXDB-32 restart benchmark: prompt-prefix KV from disk vs cold, Qwen2.5 0.5B and 7B

- **Date (UTC) / duration:** 2026-12-12T18:54:51Z / not recorded
- **Requested by / task or thread:** Design the new database LLM architecture (NXDB-32)
- **Commit / branch / PR:** bcf214143 / not recorded
- **Area / components under test:** runtime (bench test)
- **Machine:** cloud container

## What was tested and why

Does keeping the prompt-prefix KV on disk (NEXUS_PREFIX_DISK_DIR) make the first request after a server restart fast, with the same answer? An agent sends a ~2,430-token system prompt (synthetic tool list) again after a restart.

## How it was run

tests/real/runtime/prefix_disk_bench.py: server 1 = warm-up, A cold (system+Q1), B RAM hit (system+Q2, admits the prefix to disk), wait for the write; server 2 (restart, same folders) = warm-up, C (system+Q1, from disk), D (system+Q2); server 3 (restart without the folder) = warm-up, E cold. Streamed, temperature 0, 24-token cap; client-side time to the first streamed chunk (the content gate releases short answers in one window, so it covers prefill + answer, same work in every row). Models: Qwen2.5-0.5B-Instruct Q8_0 GGUF (sha256 prefix ca59ca7f13d0e15a) and Qwen2.5-7B-Instruct Q4_K_M split GGUF (shards sha256 dfce12e3..., 539cf93f...) with NEXUS_KQUANT_NATIVE=1 (the default transcoding load was OOM-killed at 10.6 GB in this session's memory limit). Cloud 4 vCPU, 15 GB RAM; the background guard eval process was paused (SIGSTOP) during each bench.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Qwen2.5 0.5B Q8_0: A cold 22.89 s, B RAM hit 0.91 s, C after restart from disk 1.38 s, E cold after restart 22.80 s; disk file 59,779,466 B; hits 1 (2,432 tokens), load 268 ms, rejected 0. Qwen2.5 7B Q4_K_M: A cold 531.3 s, B RAM hit 6.17 s, C from disk after restart 6.55 s, E cold after restart 532.1 s; file 278,931,966 B; hits 1 (2,432 tokens), load 4,344 ms, rejected 0. Texts A=C=E and B=D for both models (bench exits 0 only then). The 7B cold time is with native K-quant kernels (slow batched prefill); the default load path would prefill faster, so its gain there would be smaller.

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Build target/release/nexus-runtime at the commit, then run the two commands above (the 7B needs about 7 GB RAM with NEXUS_KQUANT_NATIVE=1 and ~20 min on 4 vCPU).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/qwen2.5-0.5b-q8_0.json`: result file
- `results/results/qwen2.5-7b-q4_k_m.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_185451Z_runtime_bcf2141`
