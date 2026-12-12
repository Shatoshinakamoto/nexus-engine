# 2026-12-12_204915Z_catdb_365a39e — NXDB-34: catdb vs NXDB on 240,942 DBpedia documents (build, recall, latency, edits, tamper)

- **Date (UTC) / duration:** 2026-12-12T20:49:15Z / not recorded
- **Requested by / task or thread:** Design the new database LLM architecture (NXDB-34)
- **Commit / branch / PR:** 365a39e89c4d0182d55e47ec4e89f4c25cc4dda3 / not recorded (test harness at 365a39e89)
- **Area / components under test:** catdb (bench test)
- **Machine:** cloud container

## What was tested and why

Owner asked that the new NXDB format beat catdb. The same 240,942-document DBpedia corpus and the same 2,000 known-item + 2,000 topical questions went through nexus-catdb (this repo, via examples/nxdb34_catdb.rs) and nxdb (nexus-database 5d0f710). This run archives the catdb side and the combined scores.

## How it was run

Cloud container, 4 vCPU, 15 GiB. catdb build: one teach per document (no bulk path) while a guard-model eval used ~2.6 cores (NXDB build under the same load). Queries and edits one after the other with that eval paused, files in page cache, 100-question warm-up. catdb context k=4/4000 chars (default) and k=12/4500 (matched to NXDB's 1,024-token budget), beam 2. Edit: forget + re-teach 200 spread documents on a copy. Tamper: second letter of a phrase changed in a copy, SQLite PRAGMA integrity_check + nexus-catdb context. Scores by nexus-database scripts/bench/nxdb34_score.py.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

catdb: build 2,106 s, 794 MB; known-item hit 53.5 % (k4) / 54.9 % (k12), p50 79/77 ms; topical hit 73.4 %, topic precision 73.4 %, p50 188/186 ms; forget p50 38 ms (max 655), teach p50 7.9 ms; teach+forget exact. Changed passage byte: integrity_check ok and the changed text is served; changed FTS byte: integrity_check reports fts5 checksum mismatch. NXDB (same inputs): build 20 s, 250 MB; known 99.1 %, p50 3.4 ms; topical 88.5 %, precision 72.1 %, p50 39 ms; forget 7.9 ms, teach 5.4 ms; changed byte refused. catdb wins one-shot open+query (0.10 vs 0.59 s). Full table: nexus-database docs/research/nxdb34-vs-catdb.md.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

none (no test failed; catdb loses most comparisons, which is the measured result)

## Verdict: pass

No reason recorded.

## How to reproduce

cargo build --release -p nexus-catdb --example nxdb34_catdb; nxdb34_catdb build corpus.jsonl full.catdb; nxdb34_catdb query full.catdb queries-known-eval.jsonl --k 12 --max-chars 4500; nxdb34_catdb edit copy.catdb corpus.jsonl --n 200; see nexus-database docs/research/nxdb34-vs-catdb.md section 5

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/ht-results/build-catdb.err`: result file
- `results/ht-results/build-catdb.json`: result file
- `results/ht-results/catdb-edit.json`: result file
- `results/ht-results/catdb-edit.time`: result file
- `results/ht-results/catdb-known-k12.jsonl`: result file
- `results/ht-results/catdb-known-k4.jsonl`: result file
- `results/ht-results/catdb-tamper-summary.json`: result file
- `results/ht-results/catdb-topical-k12.jsonl`: result file
- `results/ht-results/catdb-topical-k4.jsonl`: result file
- `results/ht-results/runs.json`: result file
- `results/ht-results/scores.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_204915Z_catdb_365a39e`
