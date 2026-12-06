# 2026-12-06_210239Z_runtime-ogec_5ffccd8 — nexus-runtime full test suite after OGEC-6c (1283 passed, 2 pre-existing failures)

- **Date (UTC) / duration:** 2026-12-06T21:02:39Z / not recorded
- **Requested by / task or thread:** OGEC-6c native fast voice
- **Commit / branch / PR:** 5ffccd84 / not recorded
- **Area / components under test:** runtime-ogec (unit test)
- **Machine:** cloud container

## What was tested and why

Every unit and integration test of nexus-runtime after the VITS voice, the dictionary pronunciation, the speech engine choice and the idle-release change, to catch regressions outside the speech code.

## How it was run

cargo test --release -p nexus-runtime --no-fail-fast on the cloud container (4 vCPU). Real-model tests that need NEXUS_REAL_MEDIA_DIR or other model folders skip themselves.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1283 passed, 2 failed, 8 ignored.

passed 1283, failed 2, skipped 8.

## Failures and analysis

desktop_tasks_server::desktop_tasks_cover_slices_gpu_updates_and_media and direct_load::links_leading_outside_the_models_folder_are_not_listed. Both fail on main before this change (recorded in earlier OGEC suite runs 2026-12-05 153549Z / 200705Z and in project notes: the hard-link and symlink checks depend on the cloud container's filesystem). Neither touches speech code.

## Verdict: partial

Partial: the two failures are pre-existing and unrelated; no new failures.

## How to reproduce

Check out commit `5ffccd84` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/suite.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_210239Z_runtime-ogec_5ffccd8`
