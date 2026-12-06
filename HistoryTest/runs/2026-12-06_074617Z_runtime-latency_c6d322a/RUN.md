# 2026-12-06_074617Z_runtime-latency_c6d322a — Full nexus-runtime + nexus-ternary-kernels suite with LAT-1..5 (spin pool default)

- **Date (UTC) / duration:** 2026-12-06T07:46:17Z / not recorded
- **Requested by / task or thread:** thread: Find latency improvements across source code
- **Commit / branch / PR:** c6d322a9 / not recorded
- **Area / components under test:** runtime-latency (integration test)
- **Machine:** cloud container

## What was tested and why

All test targets of nexus-runtime and nexus-ternary-kernels with the spinning pool as the default, the head-split attention and the AVX2 attention kernel.

## How it was run

cargo test --release -p nexus-runtime -p nexus-ternary-kernels --no-fail-fast, cloud box, as root. Ran on the working tree before LAT-6 (BPE ranks) and a lint-only edit (is_multiple_of); those are covered by run 2026-12-06_074531Z (lib tests on the merged commit, incl. bpe_incremental_ranks_equal_full_rescan).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1303 passed, 2 failed, 9 ignored.

passed 1303, failed 2, skipped 9.

## Failures and analysis

desktop_tasks_server (desktop_tasks_cover_slices_gpu_updates_and_media) and direct_load (links_leading_outside_the_models_folder_are_not_listed, a symlink-permission test that fails when run as root). Both were recorded as failing before this work (runtime-methods runs 2026-12-05_203546Z and _204149Z); not caused by LAT.

## Verdict: partial

partial: two known pre-existing failures; no new failure.

## How to reproduce

cargo test --release -p nexus-runtime -p nexus-ternary-kernels --no-fail-fast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/full-suite.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_074617Z_runtime-latency_c6d322a`
