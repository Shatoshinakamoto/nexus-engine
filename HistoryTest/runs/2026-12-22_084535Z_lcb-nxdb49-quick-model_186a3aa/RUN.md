# 2026-12-22_084535Z_lcb-nxdb49-quick-model_186a3aa — NXDB-49-1 cloud smoke: store merge of Qwen2.5 0.5B base + Instruct vs Instruct, LCB v6 easy 40

- **Date (UTC) / duration:** 2026-12-22T08:45:35Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 186a3aa849c37e1d48bcf162f484357665574f58 / not recorded
- **Area / components under test:** lcb-nxdb49-quick-model (eval test)
- **Machine:** cloud container

## What was tested and why

Quick model = nxdb lineage merge 0.5/0.5 of Qwen2.5-0.5B base and Instruct (F16 GGUF from the pinned safetensors via scripts/research/nxdb49_st_to_gguf_f16.py; kinship 0.9975), rebuilt with nxdb lineage export; greedy LCB v6 easy 40 (seed 1), max 1000 tokens, native nexus-runtime serve

## How it was run

converter check: greedy output of the converted Instruct GGUF equals the native safetensors load on 4 prompts x 40 tokens; run.sh in this folder

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Instruct 1/40 (2.5 %, CI 0.44-12.88); store merge 0/40 (CI 0-8.76), 36/40 answers hit the 1000-token limit (instruct 0/40); base not run (stopped to free memory for 49-3; PC runs the 1.5B pair)

passed 1, failed 79, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

0.5B is at the LCB floor; the merge rambles to the token limit. The PC run at 1.5B is the real measurement (PC-NXDB-49-1).

## How to reproduce

Check out commit `186a3aa849c3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/q05-instruct-st.results.jsonl`: result file
- `results/results/q05-instruct-st.score.json`: result file
- `results/results/q05-merged.results.jsonl`: result file
- `results/results/q05-merged.score.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_084535Z_lcb-nxdb49-quick-model_186a3aa`
