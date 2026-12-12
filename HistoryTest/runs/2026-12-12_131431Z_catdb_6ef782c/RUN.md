# 2026-12-12_131431Z_catdb_6ef782c — LRN-PC-2 similar lessons on 300 real errors

- **Date (UTC) / duration:** 2026-12-12T13:14:31Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 6ef782c81 / not recorded
- **Area / components under test:** catdb (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Precision and recall of lessons similar (LRN-10) at the 0.5 threshold on real tool and test errors.

## How it was run

482 distinct error texts collected from logs on A: and HistoryTest, 300 sampled with seed 18, labelled by hand-written rules fixed before any similarity result was seen (named environmental cause, else failing test, else message kind), recorded in a fresh database, then queried with k=20.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

{
 "errors": 300,
 "lessons": 124,
 "labels": 101,
 "exact_merged": 176,
 "exact_shape_mixing_labels": 11,
 "current": {
  "hints": 373,
  "precision": 0.064,
  "pair_recall": 0.273,
  "queries_with_a_match": 32,
  "query_recall": 0.562
 },
 "one_slot_only": {
  "hints": 100,
  "precision": 0.2,
  "pair_recall": 0.227,
  "queries_with_a_match": 32,
  "query_recall": 0.438
 },
 "jaccard_05": {
  "hints": 273,
  "precision": 0.015,
  "pair_recall": 0.045,
  "queries_with_a_match": 32,
  "query_recall": 0.125
 },
 "jaccard_06": {
  "hints": 64,
  "precision": 0.062,
  "pair_recall": 0.045,
  "queries_with_a_match": 32,
  "query_recall": 0.125
 },
 "jaccard_07": {
  "hints": 24,
  "precision": 0.0,
  "pair_recall": 0.0,
  "queries_with_a_match": 32,
  "query_recall": 0.0
 },
 "wrong": [
  {
   "how": "one_slot",
   "sim": 0.92,
   "a": "test:two_nodes_exchange_verify_merge_and_share_over_the_swarm",
   "b": "env:no-sandbox"
  },

passed 0, failed 1, skipped 0.

## Failures and analysis

Precision is 0.064 at the current threshold and no tested threshold up to 0.7 helps. Exact shapes also merge unrelated failures. errors in mixed shapes 73 of 300 38 errors 13 labels e.g. "thread 'server::tests::test_run33_production_limits_http' (11372) panicked at crates\\nexus-runtime\\src\\server.rs:15994:9:\nassertion `left == right` failed" 8 errors 8 labels e.g. "thread 'grid_vii_rollback_artifact_exists' (11356) panicked at crates\\nexus-store\\tests\\fourth_mode_vii_profiles.rs:1050:13:\nverifier crashed" 7 errors 4 labels e.g. "thread 'cap427_energy_per_verified_task' (25420) panicked at crates\\nexus-runtime\\tests\\fourth_mode_cap_contracts.rs:4443:47:\ncalled `Result::unwrap()` on an `Err` value:" 3 errors 2 labels e.g. "thread 'a_learned_app_shared_over_the_swarm_is_imported_by_a_trusting_node' (38280) panicked at crates\\nexus-runtime\\tests\\embodb_swarm_lab.rs:102:36:\ncalled `Result::unw" 3 errors 2 labels e.g. "thread 'cap308_cost_token_latency_ledger_per_toolcard' (28512) panicked at crates\\nexus-proxy\\tests\\fourth_mode_mcp_nx_caps.rs:1001:33:\ncalled `Result::unwrap()` on an `E" Counter({'panic': 189, 'other': 111})

## Verdict: fail

The 0.5 threshold does not hold up on this data.

## How to reproduce

Check out commit `6ef782c81` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/lrn2.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/mixed.txt`: result file
- `results/pc2-report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131431Z_catdb_6ef782c`
