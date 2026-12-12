# 2026-12-12_155753Z_roster-routing_6451bb0 — NTI-12 routing study: lexical tree/search and embedding role pickers on the 50-task labelled set (80% gate not met)

- **Date (UTC) / duration:** 2026-12-12T15:57:53Z / 164.5 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS (NTI-12)
- **Commit / branch / PR:** 6451bb0dfb703249d4145014d922065d298ccdf8 / not recorded
- **Area / components under test:** roster-routing (eval test)
- **Machine:** cloud container

## What was tested and why

Plan gate for NTI-12 routing: the picker chooses the expected division on a 50-task labelled set at least 80% of the time. The labelled set (crates/nexus-catdb/tests/fixtures/nti12_role_tasks.jsonl, sha256 ecedab0f...) was written from division names before any routing result. Pre-declared pickers: tree, search k=1, search k=5 (the shipped default), and an embedding picker (nomic-embed-text-v1.5 Q8_0 served by the native nexus-runtime on loopback, top-1 and 1/rank vote over the top 5). Exploratory: search k=3 and k=10. Secondary, chosen after first results: in_suggestions = a right-division role appears among the suggested roles.

## How it was run

scripts/research/nti12_routing_study.sh: fresh catdb in mktemp, nexus-catdb roles import of the pinned roster (third_party/agency-agents, commit dca2ec4, verify first), roles eval per picker, then the embedding picker against http://127.0.0.1:11511 (nexus-runtime release build serving nomic-embed-text-v1.5.Q8_0.gguf, Apache-2.0, HF revision 0188c9bf409793f810680a5a431e7b899c46104c, sha256 3e24342164b3d94991ba9692fdc0dd08e3fd7362e0aacc396a9a5c54a544c3b7; weights not archived). Embedding text: 'search_document: {name}. {description} {vibe}' and 'search_query: {task}'. Cloud Linux x86_64, 4 vCPU, a separate CPU study running in the background (accuracy is unaffected; no timings are reported).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See results/summary.tsv-style lines in the log and artifacts/study/summary.tsv. Top-1 division: tree 27/50 (54%), search k=1 32/50 (64%), search k=5 32/50 (64%), embedding top-1 28/50 (56%), embedding vote5 28/50 (56%). In suggestions: search k=5 44/50 (88%), embedding top 5 44/50 (88%). Exploratory search k=3: 82%, k=10: 92% in suggestions. Gate 80% top-1: NOT met by any picker.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 164.5 s.

## Failures and analysis

Gate not met. Misses are mostly upstream taxonomy overlap: healthcare tasks land on specialized healthcare roles, data-privacy tasks on support-legal-compliance-checker, research has 1 agent, trend research sits in product. Overfitting risk: the in_suggestions measure was chosen after the first results; the labelled set was written by the picker's author. Follow-up NTI-76: held-out set of >= 150 tasks by someone else.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

start nexus-runtime serve --models-dir DIR_WITH_NOMIC_GGUF --port 11511; scripts/research/nti12_routing_study.sh OUT http://127.0.0.1:11511 nomic-embed-text-v1.5.Q8_0 PYTHON

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/study_out/embed.json`: other evidence
- `artifacts/study_out/eval-search-k1.json`: other evidence
- `artifacts/study_out/eval-search-k10.json`: other evidence
- `artifacts/study_out/eval-search-k3.json`: other evidence
- `artifacts/study_out/eval-search-k5.json`: other evidence
- `artifacts/study_out/eval-tree-k5.json`: other evidence
- `artifacts/study_out/import.json`: other evidence
- `artifacts/study_out/inputs.sha256`: other evidence
- `artifacts/study_out/summary.tsv`: other evidence
- `artifacts/study_out/verify.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_155753Z_roster-routing_6451bb0`
