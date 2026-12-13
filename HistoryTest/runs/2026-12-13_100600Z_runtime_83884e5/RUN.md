# 2026-12-13_100600Z_runtime_83884e5 — NXDB-39 chat eval through nexus-runtime: NXDB 94 vs catdb 57 vs none 52 of 100 (1.5B model)

- **Date (UTC) / duration:** 2026-12-13T10:06:00Z / 6660.0 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases (NXDB-39)
- **Commit / branch / PR:** 83884e55e / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Does an NXDB store as chat context (nexus_nxdb, NXDB-39) help a small local model answer fact questions, compared with catdb context (nexus_catdb) and no context? 100 four-option fact-eval items, one chat turn each, through /v1/chat/completions.

## How it was run

Runtime nexus-runtime built from 83884e55e (sha256 prefix 90484e53401fb713), NEXUS_MATVEC_POOL=rayon. nxdb built from nexus-database 031994b (sha256 prefix 020e2e26b7454aa9). Model qwen2.5-coder-1.5b-instruct Q4_K_M (local GGUF, not committed). NXDB budget 1,024 tokens; catdb k 4 / 4,000 characters; max_tokens 48. Harness tests/real/runtime/nxdb_chat_eval.py; Wilson 95 % CI and exact McNemar by a summary script. Same store and catdb file as docs/research/nxdb39-chat-hook.md in nexus-database.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Right of 100: none 52 (CI 42.3-61.5), catdb 57 (47.2-66.3), NXDB 94 (87.5-97.2). NXDB vs catdb 40 vs 3 discordant (p = 3e-9); NXDB vs none 45 vs 3; catdb vs none 20 vs 15 (p = 0.50). Run 1 (before the fit_to_gate fix) had NXDB 82 with 12 turns refused by the gate; all 12 are right now, none lost. NXDB misses 6: 4 with the page in context, 2 without. catdb 3 turns refused by the runtime child-safety prompt screen (build predates the switchable broad screen). Prompt tokens mean 1,226 NXDB / 806 catdb / 72 none; compose 80 ms p50. Seconds per turn indicative only (box shared with builds).

passed 94, failed 6, skipped not counted; duration 6660.0 s.

## Failures and analysis

No harness failures. catdb: 3 turns refused by the content screen (false flag on retrieved context). An earlier run 2 is not archived as a result: the runtime spin worker pool collapsed while cargo builds shared the CPU and the run crawled; it was stopped and replaced by this run with NEXUS_MATVEC_POOL=rayon.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I tests/real/runtime/nxdb_chat_eval.py --runtime target/release/nexus-runtime --nxdb PATH/nxdb --model MODEL.gguf --store STORE --catdb full.catdb --items items-nocontext.jsonl --gold gold.jsonl --limit 100 --max-tokens 48 --out eval3.json (with NEXUS_MATVEC_POOL=rayon)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/chat-eval-summary.json`: result file
- `results/eval3-report.json`: result file
- `results/run1-report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_100600Z_runtime_83884e5`
