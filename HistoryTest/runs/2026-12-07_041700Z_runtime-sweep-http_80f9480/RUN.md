# 2026-12-07_041700Z_runtime-sweep-http_80f9480 — Sweep modes through POST /v1/nexus/sweep/run on real docs, Qwen2.5 0.5B (cloud CPU)

- **Date (UTC) / duration:** 2026-12-07T04:17:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 80f9480d0538c3cde388526b835ebe274e69edfa / not recorded
- **Area / components under test:** runtime-sweep-http (bench test)
- **Machine:** cloud container

## What was tested and why

Seven sweep configurations x seven real-document questions (tests/real/runtime/fixtures/sweep_real_corpus.json, 21 slices of 1500 chars) through the desktop's HTTP route on the native runtime, direct-load qwen2.5-0.5b.gguf. Hypotheses EXP-SWP-01/02/06 and incremental-over-HTTP cost parity.

## How it was run

nexus-runtime serve --host 127.0.0.1 with a models folder holding the GGUF; tests/real/runtime/sweep_bench_http.py. Part A (all configs) ran under history_test run, whose default 1-hour timeout stopped it during until_ranked_k4 (after 30 of 49 pairs; nothing was recorded then). Part B re-ran until_ranked_k4, until_ranked_doubling and incremental_ranked_k4 directly. combined.json/.md = part A without its cut until_ranked_k4 rows + part B.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

| config | correct | answered (false stops) | mean cycles | mean prompt tok | mean wall s |
|---|---|---|---|---|---|
| oneshot_full | 1/7 | 2 (1) | 1.0 | 8967 | 249.9 |
| full_k4 | 0/7 | 2 (2) | 6.0 | 9820 | 104.2 |
| cycles2_k4 | 0/7 | 0 (0) | 2.0 | 3555 | 38.6 |
| until_seq_k4 | 0/7 | 2 (2) | 5.1 | 8476 | 91.2 |
| until_ranked_k4 | 0/7 | 1 (1) | 6.0 | 9802 | 111.5 |
| until_ranked_doubling | 0/7 | 1 (1) | 9.6 | 9268 | 88.1 |
| incremental_ranked_k4 | 0/7 | 1 (1) | 6.0 | 9802 | 105.3 |

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

The 0.5B model is too weak for this corpus: 1/49 correct overall (oneshot q1). Sweeps mostly answered NOT FOUND even when the ranked window held the fact; 9 accepted answers were wrong though grounded (false stops: quoted a real sentence that does not answer). Accuracy hypotheses cannot be judged on this model; they move to Gemma 4 E2B (cloud, reduced) and Gemma 4 26B (PC).

## Verdict: partial

No reason recorded.

## How to reproduce

nexus-runtime serve --models-dir <dir with qwen2.5-0.5b.gguf> --host 127.0.0.1 --port 11499; python3 -I tests/real/runtime/sweep_bench_http.py --base http://127.0.0.1:11499 --model qwen2.5-0.5b --fixture tests/real/runtime/fixtures/sweep_real_corpus.json --out <new folder>

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/qwen05-combined.json`: other evidence
- `artifacts/qwen05-combined.md`: other evidence
- `artifacts/results.json`: other evidence
- `artifacts/summary.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bench-qwen05-b.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_041700Z_runtime-sweep-http_80f9480`
