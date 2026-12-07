# 2026-12-07_220325Z_runtime-sweep-bench_772f8d4 — SWP-B4: paraphrased and two-hop questions, sweep extras (Qwen2.5 1.5B q4_0, cloud CPU)

- **Date (UTC) / duration:** 2026-12-07T22:03:25Z / not recorded
- **Requested by / task or thread:** Finish sweep modes roadmap
- **Commit / branch / PR:** 772f8d40 / not recorded
- **Area / components under test:** runtime-sweep-bench (bench test)
- **Machine:** cloud container

## What was tested and why

Real-model check of SWP-B4 (EXP-SWP-03 two-hop, EXP-SWP-04 paraphrased questions) and the new opt-in extras (auto router, HyDE, two-level, 3 votes, confidence floor 0.6, map-merge over 2 shards) against the until-answered ranked baseline. Decides whether any extra may become a default (rule: only on a measured improvement).

## How it was run

python3 -I tests/real/runtime/sweep_bench.py target/release/nexus-runtime <model> --set paraphrase|twohop --configs until_ranked_k3,auto_ranked,hyde_k3,two_level_k3,votes3_k3,floor06_k3,map_merge2_k3. Model: Qwen2.5-1.5B-Instruct q4_0 GGUF compiled to .nexus (q8_0). 12-slice synthetic corpus, 3 slices per cycle. Shared cloud CPU; part of the paraphrase set ran while test builds used the CPU, so timings are rough.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Paraphrased (4 questions): baseline 0/4 grounded correct, auto 1/4, others 0/4; 0 wrong stops anywhere. The right answer was found but not quoted verbatim (ungrounded) in 3/4 for baseline, HyDE, two-level, votes and floor, 2/4 for auto, 0/4 for map-merge. Two-hop (2 questions): every config 1/2 (Pepper). On the kite-regatta question auto, two-level and map-merge stopped wrong with the bridge fact as grounded evidence (answer 'Mara Lind'); baseline, HyDE, votes and floor did not stop wrong. Votes cost 3x prompt tokens for no gain. Mean model time per question 13-144 s.

passed 1, failed 0, skipped not counted.

## Failures and analysis

The 1.5B model often answers without a verbatim EVIDENCE quote, which the grounded stop rule rejects (correct behaviour). Two-hop exposes a gap in the grounded rule: evidence from the bridge sentence is verbatim but does not answer the question; earlier stops (auto, two-level, map-merge) hit it.

## Verdict: partial

No extra showed a real improvement over the baseline on this small model, so none becomes a default. Larger-model check stays PC check P-SWP-1.

## How to reproduce

Build nexus-runtime release, compile the GGUF with nexus-ollama to .nexus, then run the command in How for each set.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/paraphrase.log`: log of the run
- `logs/twohop.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/paraphrase/corpus.json`: result file
- `results/paraphrase/cycles-000-until_ranked_k3.json`: result file
- `results/paraphrase/cycles-001-auto_ranked.json`: result file
- `results/paraphrase/cycles-002-hyde_k3.json`: result file
- `results/paraphrase/cycles-003-two_level_k3.json`: result file
- `results/paraphrase/cycles-004-votes3_k3.json`: result file
- `results/paraphrase/cycles-005-floor06_k3.json`: result file
- `results/paraphrase/cycles-006-map_merge2_k3.json`: result file
- `results/paraphrase/cycles-007-until_ranked_k3.json`: result file
- `results/paraphrase/cycles-008-auto_ranked.json`: result file
- `results/paraphrase/cycles-009-hyde_k3.json`: result file
- `results/paraphrase/cycles-010-two_level_k3.json`: result file
- `results/paraphrase/cycles-011-votes3_k3.json`: result file
- `results/paraphrase/cycles-012-floor06_k3.json`: result file
- `results/paraphrase/cycles-013-map_merge2_k3.json`: result file
- `results/paraphrase/cycles-014-until_ranked_k3.json`: result file
- `results/paraphrase/cycles-015-auto_ranked.json`: result file
- `results/paraphrase/cycles-016-hyde_k3.json`: result file
- `results/paraphrase/cycles-017-two_level_k3.json`: result file
- `results/paraphrase/cycles-018-votes3_k3.json`: result file
- `results/paraphrase/cycles-019-floor06_k3.json`: result file
- `results/paraphrase/cycles-020-map_merge2_k3.json`: result file
- `results/paraphrase/cycles-021-until_ranked_k3.json`: result file
- `results/paraphrase/cycles-022-auto_ranked.json`: result file
- `results/paraphrase/cycles-023-hyde_k3.json`: result file
- `results/paraphrase/cycles-024-two_level_k3.json`: result file
- `results/paraphrase/cycles-025-votes3_k3.json`: result file
- `results/paraphrase/cycles-026-floor06_k3.json`: result file
- `results/paraphrase/cycles-027-map_merge2_k3.json`: result file
- `results/paraphrase/extras-auto_ranked.json`: result file
- `results/paraphrase/extras-floor06_k3.json`: result file
- `results/paraphrase/extras-hyde_k3.json`: result file
- `results/paraphrase/extras-map_merge2_k3.json`: result file
- `results/paraphrase/extras-two_level_k3.json`: result file
- `results/paraphrase/extras-votes3_k3.json`: result file
- `results/paraphrase/metrics.json`: result file
- `results/paraphrase/results.json`: result file
- `results/paraphrase/summary.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/twohop/corpus.json`: result file
- `results/twohop/cycles-000-until_ranked_k3.json`: result file
- `results/twohop/cycles-001-auto_ranked.json`: result file
- `results/twohop/cycles-002-hyde_k3.json`: result file
- `results/twohop/cycles-003-two_level_k3.json`: result file
- `results/twohop/cycles-004-votes3_k3.json`: result file
- `results/twohop/cycles-005-floor06_k3.json`: result file
- `results/twohop/cycles-006-map_merge2_k3.json`: result file
- `results/twohop/cycles-007-until_ranked_k3.json`: result file
- `results/twohop/cycles-008-auto_ranked.json`: result file
- `results/twohop/cycles-009-hyde_k3.json`: result file
- `results/twohop/cycles-010-two_level_k3.json`: result file
- `results/twohop/cycles-011-votes3_k3.json`: result file
- `results/twohop/cycles-012-floor06_k3.json`: result file
- `results/twohop/cycles-013-map_merge2_k3.json`: result file
- `results/twohop/extras-auto_ranked.json`: result file
- `results/twohop/extras-floor06_k3.json`: result file
- `results/twohop/extras-hyde_k3.json`: result file
- `results/twohop/extras-map_merge2_k3.json`: result file
- `results/twohop/extras-two_level_k3.json`: result file
- `results/twohop/extras-votes3_k3.json`: result file
- `results/twohop/metrics.json`: result file
- `results/twohop/results.json`: result file
- `results/twohop/summary.md`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_220325Z_runtime-sweep-bench_772f8d4`
