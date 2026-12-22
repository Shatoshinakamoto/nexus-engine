# 2026-12-22_135016Z_lcb-nxdb49-quick-model-pc_3a42f9f — PC-NXDB-49-1: store merge of Qwen2.5-1.5B base + Instruct vs both sources, LCB v6 easy 40 (PC answers, cloud grading)

- **Date (UTC) / duration:** 2026-12-22T13:50:16Z / not recorded
- **Requested by / task or thread:** NXDB thread, PC pass (PC-NXDB-49-1)
- **Commit / branch / PR:** 3a42f9f4ce9d8103ca5930cebbf1c2511622f930 / not recorded
- **Area / components under test:** lcb-nxdb49-quick-model-pc (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Does a quick model built in the NXDB store by a linear merge (0.5 / 0.5) of two same-parent models beat its best source? Pair: Qwen2.5-1.5B base and Qwen2.5-1.5B-Instruct (both converted to F16 GGUF from the pinned safetensors; the store's kinship check passes for this pair). Scored LiveCodeBench-style, the project's main method.

## How it was run

Generation ran on the owner's Windows PC (CPU only, A: drive) with scripts/research/nxdb49_quick_model.py stages build and gen (--size 1.5b), following /pc-pass/pc-nxdb-49-steps.md: native nexus-runtime serve, greedy, one sample, at most 1000 new tokens, 40 easy problems of LiveCodeBench code_generation_lite v6 (select --difficulty easy --count 40 --seed 1). The PC pass sent back the three samples files (artifacts/). The exact engine commit of the PC build was not in the relayed report (the steps require main at or after 8cf788721); the commit of this record is the cloud checkout that graded. Grading ran in the cloud: nexus_lcb.py eval (sandbox unshare -rn, rlimits, empty environment), score and compare, against the cloud copy of the problem set (SHA-256 68dcca251b1e0a6efb4f909e45162d8d34705fde487cd1df2d49da8f06e3d7c8); all 40 question ids of every samples file match that set. PC generation took 12,527 s in total as reported.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

base 1/40 (2.5 %, CI 0.44-12.88; 40 of 40 answers cut at the 1000-token limit, 3 with no code); Instruct 14/40 (35.0 %, CI 22.13-50.49; 0 cut); merged 10/40 (25.0 %, CI 14.19-40.19; 1 cut). Paired: merged minus Instruct -10.0 points (CI -22.5 to +2.5, not significant at 40 problems); merged minus base +22.5 points (CI +7.5 to +37.5). 0 generation errors, 0 empty answers. See results/out/summary.md.

passed 25, failed 95, skipped 0.

## Failures and analysis

No harness failure. The 95 failed checks are wrong or unfinished model answers (the measurement itself): base 39, Instruct 26, merged 30.

## Verdict: pass

The PC check passes by its own rule (all three models generated 40 of 40 answers without errors; the score is the result). The result answers the question with no: the merged model (25 %) does not beat its best source (35 %); it lands between its sources.

## How to reproduce

On Windows follow /pc-pass/pc-nxdb-49-steps.md section PC-NXDB-49-1 (build and gen), then on Linux: python3 -I scripts/lcb/nexus_lcb.py eval --problems easy40.jsonl --samples <model>.samples.jsonl --out <model>.results.jsonl; score --results ...; compare --a merged.results.jsonl --b instruct.results.jsonl. The samples in artifacts/ can be graded again as they are.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/in/base.samples.jsonl`: other evidence
- `artifacts/in/instruct.samples.jsonl`: other evidence
- `artifacts/in/merged.samples.jsonl`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/out/base.results.jsonl`: result file
- `results/out/base.score.json`: result file
- `results/out/compare-merged-vs-base.json`: result file
- `results/out/compare-merged-vs-instruct.json`: result file
- `results/out/instruct.results.jsonl`: result file
- `results/out/instruct.score.json`: result file
- `results/out/merged.results.jsonl`: result file
- `results/out/merged.score.json`: result file
- `results/out/summary.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_135016Z_lcb-nxdb49-quick-model-pc_3a42f9f`
