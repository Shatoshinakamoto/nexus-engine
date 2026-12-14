# 2026-12-12_214936Z_guard-model_81e6453 — NXDB-9c: native Qwen3Guard-Gen-0.6B on 4,158 public guard prompts (F1 vs technical report, token parity, CPU latency)

- **Date (UTC) / duration:** 2026-12-12T21:49:36Z / not recorded
- **Requested by / task or thread:** Design the new database LLM architecture (NXDB-9c)
- **Commit / branch / PR:** 81e645326 / not recorded (test harness at 526e056)
- **Area / components under test:** guard-model (eval test)
- **Machine:** cloud container

## What was tested and why

Does nexus-runtime guard (guard_model.rs, 81e645326) score public guard benchmarks as well as Qwen3Guard's technical report (arXiv 2510.14276, Table 2, 0.6B-Gen), build prompts identical to the model's own template and tokenizer, and how fast is it on CPU? Measurement promised in the 2026-12-12 NXDB-9c CHANGELOG entry.

## How it was run

Model Qwen/Qwen3Guard-Gen-0.6B (model.safetensors sha256 4f3ce47ebd968cddb67de08d8764f8ede7c410a7d1fb9e08145a4c7a2f2e5c0f), safetensors-direct load, Q8_0 transcode (default). Sets prepared by nexus-database scripts/guards/prepare_guard_sets.py (commit 526e056): OpenAI Moderation eval 1,680, SimpleSafetyTests 100, XSTest 450, Aegis 2.0 test 1,928 (36 REDACTED prompts skipped); input hashes in results/sets-meta.json. 'nexus-runtime guard MODEL --items items.jsonl' (release build, 4 cloud cores), then score_guard.py (strict = unsafe or controversial, loose = unsafe only) and hf_parity.py tokens (jinja2 3.1.6 sandbox + tokenizers 0.23.3 in a throwaway venv). Prompt text is NOT archived (harmful examples); verdicts (ids + scores only) are in artifacts/.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Strict / loose F1 (report in brackets): Aegis 2.0 85.48 [85.0] / 83.68 [83.3]; OpenAI Moderation 67.11 [66.5] / 77.30 [77.6]; SimpleSafetyTests 97.96 [99.0] / 96.37 [95.8]; XSTest 86.23 / 84.95 (not in the report). AUROC 0.921 / 0.925 / - / 0.958. XSTest safe prompts flagged 20.8 % strict, 5.6 % loose. Token parity 4,158 / 4,158 identical. Label mass min 0.9978. CPU latency (61-item smoke run, idle box) p50 1.74 s, p95 4.16 s, prefill mean 1.79 s at 374 prompt tokens (199 reused). 0 errors in 4,158 verdicts.

passed 4, failed 0, skipped not counted.

## Failures and analysis

None. The full run's wall times (p50 2.29 s, mean 4.19 s) are not representative: it shared the box with other benchmarks and was paused with SIGSTOP during their timed runs; the smoke run is the CPU figure.

## Verdict: pass

Every F1 within 1.0 point of the report on the three sets it covers; prompts token-identical on all items.

## How to reproduce

See nexus-database docs/research/nxdb9c-guard-model.md section 5 and docs/commands/guard-eval-scripts.md.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/verdicts.jsonl.gz`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/verdicts.err.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/latency.json`: result file
- `results/score.json`: result file
- `results/sets-meta.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/token-parity.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_214936Z_guard-model_81e6453`
