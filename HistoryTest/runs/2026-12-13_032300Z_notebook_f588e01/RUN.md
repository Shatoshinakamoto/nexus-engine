# 2026-12-13_032300Z_notebook_f588e01 — NTI-107 gate: notebook on the NTI-65 question set, Qwen2.5-7B

- **Date (UTC) / duration:** 2026-12-13T03:23:00Z / 3500.0 s
- **Requested by / task or thread:** NTI-107 (thread Finish document and catdb follow-ups)
- **Commit / branch / PR:** f588e018 / not recorded
- **Area / components under test:** notebook (eval test)
- **Machine:** cloud container

## What was tested and why

Plan row NTI-107 gate: at least 90% right on the 20 in-scope NTI-65 questions with a 7B-class local model, every shown citation opens its passage, every out-of-scope question refused.

## How it was run

Release nexus-catdb built from the tree committed as f588e018 (notebook.rs unchanged since). Taught 4 picked feature pages (agent-memory, agent-transcripts, document-conversion, nexus-pack) into docs/features and 4 distractor pages into docs/other with --chunk-chars 1500; asked the 24 NTI-65 questions with --doc picks; model qwen2.5-7b-instruct-q4_k_m (Apache-2.0, sha256 65b8fcd9...1423) on a loopback nexus-runtime; one overview --speak attempt.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

In scope 16/20 right (80%), 12 of them inside a cited sentence; citations 12/12 resolve (passage opens, in a picked document, holds the sentence's spans), all 12 into the gold file; unsupported sentences shown marked 5; only picked sources ever shown; out of scope 4/4 refused; 150.7 s per answer on 4 CPU cores.

passed 2, failed 1, skipped not counted; duration 3500.0 s.

## Failures and analysis

Gate (a) NOT met (16 < 18). All 4 misses are retrieval: the passage with the fact was not among the 4 shown (remember size cap, transcript file cap, helper input cap, secret-looking file names), so the model correctly said it was not in the sources. The overview --speak attempt got empty_text: the overview had no cited sentence to read (paraphrase), and the cloud image has no voice model anyway (NTI-PC-65).

## Verdict: fail

Gate (a) failed; (b) and (c) passed.

## How to reproduce

python3 scripts/research/nti107_notebook_gate.py --catdb target/release/nexus-catdb --docconv target/release/nexus-docconv --model qwen2.5-7b-instruct-q4_k_m --endpoint http://127.0.0.1:PORT --work NEWDIR --out OUT.json

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate-7b.json`: result file
- `results/gate-summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_032300Z_notebook_f588e01`
