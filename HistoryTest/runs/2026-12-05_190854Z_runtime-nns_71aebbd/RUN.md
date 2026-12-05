# 2026-12-05_190854Z_runtime-nns_71aebbd — nexus-runtime tests on main merged with NNS-9 part 3, compared with plain main

- **Date (UTC) / duration:** 2026-12-05T19:08:54Z / 900.0 s
- **Requested by / task or thread:** NNS-9 part 3
- **Commit / branch / PR:** 71aebbd3 / merge claude/project-thread-d4u7oq into main
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Owner-approved merge of the faster Q2A kernel, opt-in sidecar cold start and Windows page release into main; check the merged tree fails nothing main does not.

## How it was run

cargo test --release --no-fail-fast -p nexus-runtime on the merged tree and on origin/main in a detached worktree (same target dir); mpi_inject_http re-run 3 times.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Merged: 1188 passed, 8 failed. origin/main: 1188 passed, 7 failed (the same 7). The extra one, inject_route_refuses_pictures_it_cannot_use, passed 2 of 3 re-runs (timing race; file untouched).

passed 1188, failed 8, skipped 8; duration 900.0 s.

## Failures and analysis

Same 7 on both: 5 training tests refused by the cloud disk guard (10.7 GiB free, need 11), desktop_tasks hard-link 422 test, links_leading_outside_the_models_folder_are_not_listed. Plus the flaky injection test.

## Verdict: partial

No reason recorded.

## How to reproduce

git merge claude/project-thread-d4u7oq onto origin/main; cargo test --release --no-fail-fast -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/main-tests.log`: log of the run
- `logs/origin-main-tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_190854Z_runtime-nns_71aebbd`
