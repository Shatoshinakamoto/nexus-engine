# 2026-12-01_165411Z_runtime-nns_9cc7e11 — NNS-7 regression: nexus-runtime lib and NNS / SD integration tests

- **Date (UTC) / duration:** 2026-12-01T16:54:11Z / not recorded
- **Requested by / task or thread:** NNS-7 step cache
- **Commit / branch / PR:** 9cc7e110 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Regression after adding the diffusion step cache: library unit tests (including neuro_step_cache grammar, warm-up/last-step protection, adaptive run cap) and the NNS and SD integration tests.

## How it was run

Cloud container, 4 vCPU, release build. The two real-model tests (nns_step_cache_real, sd_multistep_real) skip without NEXUS_REAL_SD2_DIR and count as passed here; the step cache real run is archived separately.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

868 passed, 0 failed, 3 ignored (lib 842, nns_gate 7, nns_moe 4, nns_nxn 3, nns_recover 4, nns_reuse 3, nns_server 2, nns_step_cache_real 1 skipped-body, sd_multistep_real 2 skipped-body).

passed 868, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test --release -p nexus-runtime --lib --test nns_gate --test nns_moe --test nns_nxn --test nns_recover --test nns_reuse --test nns_server --test nns_step_cache_real --test sd_multistep_real

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/regress.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_165411Z_runtime-nns_9cc7e11`
