# 2026-12-12_221749Z_nti76-routing_1dd1e7a — NTI-76 role routing on the 184-task held-out set (L1-L3, Phi-4-mini M1/M2)

- **Date (UTC) / duration:** 2026-12-12T22:17:49Z / not recorded
- **Requested by / task or thread:** Finish agent roster follow-ups
- **Commit / branch / PR:** 1dd1e7a6a756ca88563cd277f88385200b806c66 (plus uncommitted changes) / not recorded
- **Area / components under test:** nti76-routing (eval test)
- **Machine:** cloud container

## What was tested and why

Gate for automatic role assignment: >=80% top-1 division on a held-out set written by someone other than the picker's author, no drop on the 50-task set. Pickers pre-declared in crates/nexus-catdb/tests/fixtures/nti76/DECLARED.md.

## How it was run

scripts/research/nti76_llm_picker.py on heldout_tasks.jsonl (184) and nti12_role_tasks.jsonl (50); roster = nexus-catdb roles import of third_party/agency-agents @dca2ec4; Phi-4-mini-instruct Q4_K_M on native nexus-runtime serve (CPU, loopback), greedy, KV prefix resume. Baseline (Rust roles pick search k=5) 123/184 measured earlier in this thread.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Held-out top-1: L1 125/184 (67.9%), L2 124 (67.4%), L3 127 (69.0%), M1 85 (46.2%), M2 122 (66.3%); baseline 123 (66.8%). 50-task: L1 36, L2 34, L3 35, M1 34, M2 39 (78%); baseline 32. 357 LLM calls in 1,286 s.

passed 0, failed 5, skipped not counted.

## Failures and analysis

No picker reaches 80% on the held-out set. M1 overuses testing/marketing/engineering/design; 6 answers had no division id.

## Verdict: fail

No reason recorded.

## How to reproduce

See docs/research/nti76-role-routing-study.md, Reproduce.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/progress.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nti76art/dev-M.json`: result file
- `results/nti76art/dev-M.txt`: result file
- `results/nti76art/heldout-M.json`: result file
- `results/nti76art/heldout-M.txt`: result file
- `results/nti76art/progress.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_221749Z_nti76-routing_1dd1e7a`
