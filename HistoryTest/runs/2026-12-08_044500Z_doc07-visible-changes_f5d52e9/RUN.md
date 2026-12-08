# 2026-12-08_044500Z_doc07-visible-changes_f5d52e9 — Section-6 changes 2 and 7 landed with tests

- **Date (UTC) / duration:** 2026-12-08T04:45:00Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM thread (UNX-DOC-07)
- **Commit / branch / PR:** f5d52e96590a9c9d1b19785a740139d88a75b361 / not recorded
- **Area / components under test:** doc07-visible-changes (unit test)
- **Machine:** cloud container

## What was tested and why

UNX-DOC-07: the last two announced behaviour changes (model-list values file-derived or unknown; GGUF without general.architecture refused as unknown) plus the regression suites they touch.

## How it was run

cargo test -p nexus-runtime --lib; cargo test -p nexus-ollama --no-fail-fast (CARGO_PROFILE_*_DEBUG=0). Uncommitted working tree on top of the recorded commit; the commit that lands it follows.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-runtime lib: 1105 passed, 0 failed, 5 ignored (incl. new superblock_listing_values_are_file_derived_or_unknown). nexus-ollama: all suites pass (incl. new gguf_without_architecture_is_refused_as_unknown) except golden_container_corpus_matches_byte_for_byte, which fails identically with the change stashed (pre-existing, left 3 vs right 2 at line 200).

passed 1106, failed 1, skipped 5.

## Failures and analysis

golden_container_corpus_matches_byte_for_byte: pre-existing, not caused by this change (verified by stashing).

## Verdict: pass

New tests pass; the one failure is pre-existing and unrelated.

## How to reproduce

Check out commit `f5d52e96590a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ollama.log`: log of the run
- `logs/rtlib.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_044500Z_doc07-visible-changes_f5d52e9`
