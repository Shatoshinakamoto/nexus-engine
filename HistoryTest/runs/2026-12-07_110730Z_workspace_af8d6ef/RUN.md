# 2026-12-07_110730Z_workspace_af8d6ef — main verification: cargo test --workspace after merging 20 newer commits

- **Date (UTC) / duration:** 2026-12-07T11:07:30Z / not recorded
- **Requested by / task or thread:** main verification 2026-12-07
- **Commit / branch / PR:** af8d6eff30f75e745df166d07016f8819cbea102 / not recorded
- **Area / components under test:** workspace (unit test)
- **Machine:** cloud container

## What was tested and why

Second pass on newer main (nexus-swarm, nexus-ollama, nexus-runtime changed since the first pass)

## How it was run

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --workspace --no-fail-fast

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2175, failed 2, skipped 18.

## Failures and analysis

Only the 2 known pre-existing cloud-container failures (desktop_tasks_cover_slices_gpu_updates_and_media hard-link step; links_leading_outside_the_models_folder_are_not_listed symlink check as root). No new failures.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `af8d6eff30f7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nexus-cargo-test2.clean.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_110730Z_workspace_af8d6ef`
