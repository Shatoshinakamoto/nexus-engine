# 2026-12-07_105627Z_merge-check_0089c13 — Post-merge check of latency work on current main before the PC pass

- **Date (UTC) / duration:** 2026-12-07T10:56:27Z / not recorded
- **Requested by / task or thread:** latency audit, owner request 10:40Z
- **Commit / branch / PR:** 0089c137 / not recorded
- **Area / components under test:** merge-check (integration test)
- **Machine:** cloud container

## What was tested and why

Owner asked to make sure all new changes merged properly with no conflicts or breakage before PC runs.

## How it was run

Fast-forward to origin/main; git grep for conflict markers outside HistoryTest runs; grep that each latency change (ternary 16-wide, server prefix cache default, proxy load-only, deferred store, warmModel, content-visibility, modelWarm in Rust table) is present; history_test verify; cargo test --release nexus-ternary-kernels, nexus-proxy, nexus-runtime --lib, lc40_prefix_cache_default, lat_prefill_logits; claude-ui npm test + tsc; claude-rust-core tests.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

No conflict markers; all 7 changes present; HistoryTest chain 1569 runs OK. Kernels 61 passed; proxy 76+8 passed; runtime lib 978 passed (4 ignored); prefix-cache + prefill-logit tests 3 passed; claude-ui 356/356, tsc clean; claude-rust-core 344 passed.

passed 1826, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `0089c137` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/all.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_105627Z_merge-check_0089c13`
