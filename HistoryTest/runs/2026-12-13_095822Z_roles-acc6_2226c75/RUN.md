# 2026-12-13_095822Z_roles-acc6_2226c75 — ACC-6 paired rescore: L3 role picker vs shipped picker on the NTI-76 held-out set

- **Date (UTC) / duration:** 2026-12-13T09:58:22Z / 0.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 2226c757 / not recorded
- **Area / components under test:** roles-acc6 (eval test)
- **Machine:** cloud container

## What was tested and why

ACC-6 retest of the NTI-76 L3 lexical role picker for an accuracy gain (owner rule 2026-12-13).

## How it was run

Shipped picker per task via nexus-catdb roles eval (search, k=5) at 2226c757 on heldout_tasks.jsonl (184) and nti12_role_tasks.jsonl (50); study pickers' per-task rows from run 2026-12-12_221749Z_nti76-routing_1dd1e7a; paired McNemar + 10k bootstrap (paired.py).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Held-out: shipped 123/184 (reproduced). L3 127: 25 gained 21 lost, +2.17 pts CI [-4.89, 9.24], p 0.66. L1 125: +1.09 CI [-2.72, 4.89]. M2 122: -0.54. 50-task (development) set: L3 +6 CI [-6, 18]. Speed/usage: lexical, no model, same order as shipped.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

No picker beats the shipped one with an interval above 0 on the held-out set.

## Verdict: fail

The command ended with exit code 0.

## How to reproduce

nexus-catdb --db roles.catdb roles import --from third_party/agency-agents --out roster.json; nexus-catdb --db roles.catdb roles eval --tasks crates/nexus-catdb/tests/fixtures/nti76/heldout_tasks.jsonl > base-held.json; python3 -I paired.py HistoryTest/runs/2026-12-12_221749Z_nti76-routing_1dd1e7a/results/nti76art/

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/paired.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/base-dev.json`: result file
- `results/res/base-held.json`: result file
- `results/res/paired.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_095822Z_roles-acc6_2226c75`
