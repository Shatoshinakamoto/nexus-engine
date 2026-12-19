# 2026-12-16_112738Z_runtime_e26a063 — NXDB-50/60: .nxdb model folder loads through the engine and is bit-identical to the source GGUF

- **Date (UTC) / duration:** 2026-12-16T11:27:38Z / 2.2 s
- **Requested by / task or thread:** owner instruction: step 1 of .nxdb/.dbrt/embodied-ai vision
- **Commit / branch / PR:** e26a06393e9dae5e555ccfe95fbb46024791f77d / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** other

## What was tested and why

NXDB-50/60 step 1: make an .nxdb model folder (model.nxdbp + per-block partitions) loadable by the nexus-engine runtime and produce bit-identical logits to the source GGUF. The runtime rebuilds the folder to the exact source GGUF (verified SHA-256) and loads it through the proven GGUF direct-load path.

## How it was run

1) built the workspace; 2) built a synthetic GGUF with nexus_ollama::build_synthetic_transformer_gguf; 3) imported it into a model folder with nexus_nxdb::model::import_gguf; 4) loaded the folder through nexus_runtime::direct_load::{is_nxdb_model_folder,open_nxdb_model,open_if_direct}; 5) compared logits to the source GGUF. Tests: crates/nexus-runtime/tests/nxdb_direct_load.rs (3 tests) and the pre-existing crates/nexus-runtime/tests/direct_load.rs (split-set listing test, pre-existing environmental failure, run with changes stashed).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

cargo test -p nexus-runtime --test nxdb_direct_load: 3 passed, 0 failed (nxdb_model_folder_loads_bit_identical_to_source_gguf, open_if_direct_accepts_nxdb_model_folder, non_model_folder_is_refused). Pre-existing direct_load suite: 14 passed, 1 failed (split_sets_are_listed_once_and_a_linked_shard_hides_the_set) - identical with NXDB changes stashed, so not a regression.

passed 3, failed 0, skipped 0; exit code 0; duration 2.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd nexus-engine && cargo test -p nexus-runtime --test nxdb_direct_load

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-16_112738Z_runtime_e26a063`
