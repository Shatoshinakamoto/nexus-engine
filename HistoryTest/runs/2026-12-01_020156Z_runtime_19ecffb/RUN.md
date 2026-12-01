# 2026-12-01_020156Z_runtime_19ecffb — NNS-4 follow-up: caches off by default, real models and unit tests

- **Date (UTC) / duration:** 2026-12-01T02:01:56Z / 369.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 19ecffbb18da4161ea0c087fb75ca63a1c2590c1 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

reuse_cache unit tests (off unless on, caps, eviction) and the nns_reuse real-model tests with caches turned on through set_reuse_caches; off-by-default check on the embedding model

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 369.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `19ecffbb18da` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/input-digests.sha256`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_020156Z_runtime_19ecffb`
