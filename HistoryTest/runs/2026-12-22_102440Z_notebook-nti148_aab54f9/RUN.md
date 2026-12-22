# 2026-12-22_102440Z_notebook-nti148_aab54f9 — Notebook ranking gate on new 28-question set 148, Qwen2.5-7B

- **Date (UTC) / duration:** 2026-12-22T10:24:40Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** aab54f926f32fcd9dee3dec6ed138bc0ae82aedd / not recorded
- **Area / components under test:** notebook-nti148 (eval test)
- **Machine:** cloud container

## What was tested and why

NTI-148: notebook ranking also matches the parts of hyphen and underscore words (per-section, MAX_RECORDS). Gate on a NEW set (pages iq-quant-dequant, quantization-drift-bounds, mesh-egress, swarm-grants): >=90% of 24 in-scope right with no errors, 4 out-of-scope refused, citations resolve.

## How it was run

scripts/research/nti107_notebook_gate.py --set 148 with release nexus-catdb and nexus-runtime 7B (qwen2.5-7b-instruct-q4_k_m), resumed in 10-minute chunks. The broad child-safety screen stayed ON (default).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

In scope right 23/24 (95.8%); 14/14 citations resolve; 4/4 out-of-scope refused; only picked sources shown. 1 question errored: the runtime's SWITCHABLE broad child-safety screen refused the prompt (HTTP 400 security_error, rule ms-child-safety-broad-screen) because the shown technical passages hold the words 'explicitly' and 'kind' (the known false flag). The gate script requires zero errors, so its verdict is fail although the accuracy target is met. After the run, catdb was changed to report that case as safety_blocked instead of model_error (checked by hand on the same question).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

1 error: 'What does the mesh delta path do with a likely secret?' refused by the broad screen (false flag on benign text). Not a retrieval or model miss.

## Verdict: partial

No reason recorded.

## How to reproduce

nexus-catdb release build, 7B runtime on port 11436, python3 -I scripts/research/nti107_notebook_gate.py --catdb target/release/nexus-catdb --docconv target/release/nexus-docconv --model qwen2.5-7b-instruct-q4_k_m --set 148 --work NEWDIR --out report.json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/report.json`: other evidence
- `artifacts/rows.jsonl`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_102440Z_notebook-nti148_aab54f9`
