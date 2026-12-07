# 2026-12-07_105200Z_workspace_0089c13 — main verification: cargo test --workspace (all crates)

- **Date (UTC) / duration:** 2026-12-07T10:52:00Z / not recorded
- **Requested by / task or thread:** main verification 2026-12-07
- **Commit / branch / PR:** 0089c137521f3e62d66028f257af36ab3dd536b9 / not recorded
- **Area / components under test:** workspace (unit test)
- **Machine:** cloud container

## What was tested and why

Post-merge check of main after ~5 hours of direct pushes from many threads

## How it was run

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --workspace --no-fail-fast (debug info off: the first attempt filled the 60 GB disk)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2162, failed 2, skipped 18.

## Failures and analysis

2 failed, both known pre-existing cloud-container failures recorded in earlier runs (e.g. 2026-12-06_074617Z): desktop_tasks_cover_slices_gpu_updates_and_media (hard-link step) and links_leading_outside_the_models_folder_are_not_listed (symlink check while running as root). No new failures.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `0089c137521f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nexus-cargo-test.clean.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_105200Z_workspace_0089c13`
