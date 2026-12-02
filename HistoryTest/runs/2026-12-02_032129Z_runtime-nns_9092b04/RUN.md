# 2026-12-02_032129Z_runtime-nns_9092b04 — NNS-11 regression: full nexus-runtime suite (with matvec pool and frame/audio reuse)

- **Date (UTC) / duration:** 2026-12-02T03:21:29Z / not recorded
- **Requested by / task or thread:** NNS-11 delta reuse
- **Commit / branch / PR:** 9092b04f / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Full regression after NNS-11 (frame reuse, audio window reuse) on top of the NNS-10 matvec pool.

## How it was run

Cloud, 4 vCPU, cargo test --release -p nexus-runtime --no-fail-fast. A first attempt failed 4 training tests because the disk had 12.7 GiB free and the trainer requires 14 GiB (logs/full-diskfull.log); 9 GiB of downloaded test models were deleted and the suite re-run (logs/full.log). mpi_inject_http was then re-run 5 times alone.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Re-run: 1151 passed, 1 failed, 7 ignored. The failure, mpi_inject_http::inject_route_refuses_pictures_it_cannot_use (404 session_not_found instead of 400), is timing-dependent: alone it passed 4 of 5 runs and failed 1. The same symptom was recorded by the OGEC thread on 2026-12-01 (run 2026-12-01_144533Z), before this change; the test's own comment describes it. It uses a tiny synthetic model whose matvecs stay below the threading threshold, so the pool does not run in it.

passed 1151, failed 1, skipped not counted.

## Failures and analysis

1 flaky pre-existing test (see results); 4 disk-space refusals in the first attempt

## Verdict: partial

No reason recorded.

## How to reproduce

cargo test --release -p nexus-runtime --no-fail-fast (needs over 14 GiB free disk for the training tests)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/full-diskfull.log`: log of the run
- `logs/full.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_032129Z_runtime-nns_9092b04`
