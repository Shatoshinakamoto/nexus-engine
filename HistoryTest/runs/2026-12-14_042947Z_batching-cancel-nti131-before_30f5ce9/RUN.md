# 2026-12-14_042947Z_batching-cancel-nti131-before_30f5ce9 — NTI-131 baseline: batching mode before the fix (main 30f5ce9 serving.rs)

- **Date (UTC) / duration:** 2026-12-14T04:29:47Z / 169.5 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 30f5ce92af8bf00dfd5e65a087bcdb1e7a89627a (plus uncommitted changes) / not recorded
- **Area / components under test:** batching-cancel-nti131-before (integration test)
- **Machine:** cloud container

## What was tested and why

Same gate as run 2026-12-14_042041Z_batching-cancel-nti131_30f5ce9 on a build with serving.rs as on main 30f5ce9 (no probe while the batched caller waits), to show what the fix changes.

## How it was run

Release build with the old serving.rs, NEXUS_BATCHING=1, Qwen2.5-1.5B Q4_K_M, kinds stream, plain, completions, limit 10 s.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 169.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

git show 30f5ce92:crates/nexus-runtime/src/serving.rs > crates/nexus-runtime/src/serving.rs; build; run the wrapper with --kinds stream,plain,completions

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_042947Z_batching-cancel-nti131-before_30f5ce9`
