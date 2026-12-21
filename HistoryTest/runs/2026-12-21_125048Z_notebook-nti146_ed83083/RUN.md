# 2026-12-21_125048Z_notebook-nti146_ed83083 — Notebook window gate on new 28-question set, Qwen2.5-7B

- **Date (UTC) / duration:** 2026-12-21T12:50:48Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** ed83083f4e632e2ff50f6874b2973f7e675420ce (plus uncommitted changes) / not recorded
- **Area / components under test:** notebook-nti146 (eval test)
- **Machine:** cloud container

## What was tested and why

NTI-146: the notebook shows the sentence window of a long passage that best matches the question (was: first 1,000 chars). Gate: >=90% of 24 in-scope questions right on a NEW set (4 pages: lan-tofu-pinning, evidence-gate, guard-override-ttl, mdns-dns-sd), 4 out-of-scope refused, citations resolve.

## How it was run

scripts/research/nti107_notebook_gate.py --set 146 with release nexus-catdb and nexus-runtime 7B (qwen2.5-7b-instruct-q4_k_m), resumed in 10-minute chunks. Unrelated earlier check: the 114 development set re-ran 7 missed questions, 13/20 to 18/20 (not a gate: that set was used to build the fix).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

In scope right 20/24 (83.3%); one key was written as '65 536' while the answer says '65,536' (right by meaning: 21/24 = 87.5%); 15 of 15 citations resolve; 4/4 out-of-scope refused; one question errored and is not counted. Misses: 'unit tests passed' and 'records per section' (retrieval did not show the passage). Gate (a) 90% NOT met.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

No reason recorded.

## How to reproduce

nexus-catdb release build, 7B runtime on port 11436, python3 -I scripts/research/nti107_notebook_gate.py --catdb target/release/nexus-catdb --docconv target/release/nexus-docconv --model qwen2.5-7b-instruct-q4_k_m --set 146 --work NEWDIR --out report.json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/report.json`: other evidence
- `artifacts/rows.jsonl`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_125048Z_notebook-nti146_ed83083`
