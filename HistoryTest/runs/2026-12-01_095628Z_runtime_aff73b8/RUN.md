# 2026-12-01_095628Z_runtime_aff73b8 — Re-run of native_backends after freeing disk space

- **Date (UTC) / duration:** 2026-12-01T09:56:28Z / 151.2 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-4 batched MLA/MoE prefill)
- **Commit / branch / PR:** aff73b87d3929335481dd6df93643779fbd2d1ac (plus uncommitted changes) / claude/project-thread-hn5ooy
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

native_backends.rs, whose 4 training-job tests failed in 2026-12-01_095138Z_runtime_aff73b8 only because the growth-limit guard saw 12.41 GiB free (it needs 4 GiB plus 10 GiB kept free). Freed 5.2 GB of build output and re-ran at the same commit.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 0 (tests); exit code 0; duration 151.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aff73b87d392` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_095628Z_runtime_aff73b8`
