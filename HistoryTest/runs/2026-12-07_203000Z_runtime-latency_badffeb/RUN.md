# 2026-12-07_203000Z_runtime-latency_badffeb — PC latency check pass pc6 (LATENCY-PLAN section 6): LC-29, LAT-11, LC-39, LAT-8, LC-10, regression

- **Date (UTC) / duration:** 2026-12-07T20:30:00Z / not recorded
- **Requested by / task or thread:** latency audit, full PC pass 2026-12-07
- **Commit / branch / PR:** badffebc / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

The later full PC pass checks listed in docs/roadmap/LATENCY-PLAN.md section 6, on the owner's 12-core Zen 3 PC.

## How it was run

Remote Control on the owner's PC, detached worktree on A:, CARGO_TARGET_DIR on A:, build first then benchmarks then tests. latency_lab with env switches interleaved inside each of 3 rounds; ternary_kernel_lab 300 x3. Models SmolLM2-135M Q8_0 and Qwen2.5-0.5B Q8_0.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

LC-29: bit-identical, 1.18-1.20x (PASS). LAT-11: prefill 1536 -20.4 % SmolLM2, -8.4 % Qwen, faster in every round (PASS). LC-39: SmolLM2 64~128 best, Qwen 32 best in r1-r2 but not r3 (lead only, default unchanged). LAT-8: same tokens; speed inconclusive (directions flip, Qwen rounds 2-3 disturbed). LC-10: decode flat; prefill 24 threads median 5298 vs 5809 ms unset (lead only). Regression: runtime lib 972 passed, batched_mla_moe 6, lat11 2, lc40 1, ternary kernels 61; 0 failures. Skipped: LAT-9 (no DeepSeek-V2-Lite on PC), LAT-D1 (no node_modules, no installs), LC-22 (admin).

passed 1043, failed 0, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `badffebc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_203000Z_runtime-latency_badffeb`
