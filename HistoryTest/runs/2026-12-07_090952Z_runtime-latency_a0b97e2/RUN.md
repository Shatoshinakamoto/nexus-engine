# 2026-12-07_090952Z_runtime-latency_a0b97e2 — LC-72 PGO build vs normal release build, interleaved A/B (rejected)

- **Date (UTC) / duration:** 2026-12-07T09:09:52Z / not recorded
- **Requested by / task or thread:** latency audit LC-72
- **Commit / branch / PR:** a0b97e2c / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Does a profile-guided (PGO) build of the runtime make decode or prefill faster? Owner rule: ship only measured winners.

## How it was run

Profile-generate build (-Cprofile-generate), training runs: decode + prefill 512 tokens on SmolLM2-135M Q8_0 and Qwen2.5-0.5B Q8_0, llvm-profdata merge, then -Cprofile-use build of examples/latency_lab. Normal release build of the same commit. 3 interleaved rounds per model: LAT_ONLY=decode (5 reps, 64 tokens) and LAT_ONLY=prefill LAT_TOKENS=1024 (different from the 512 used to train, to avoid fitting the profile to the test). Cloud 4 vCPU (noisy, ~30 %).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Median of 3 rounds. SmolLM2 decode 77.6 -> 82.5 tok/s (+6 %, inside round-to-round spread 72-87). SmolLM2 prefill 1056 tok 4708 -> 5128 ms (slower). Qwen 0.5B decode 25.2 -> 25.4 tok/s (same). Qwen prefill 1075 tok 13845 -> 13692 ms (-1 %). Token ids identical (smol 6568585860019fda, qwen e6f69d7cde8572e3).

passed 24, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No gain beyond noise on either model; prefill mixed. PGO adds a two-stage build and a profile to maintain, so it is not adopted. Hot loops are explicit SIMD kernels already, which PGO cannot improve much.

## How to reproduce

Build twice with RUSTFLAGS -Cprofile-generate=/tmp/pgo, run the lab, llvm-profdata merge -o merged.profdata, rebuild with -Cprofile-use; then run /tmp/pgoab/pgo_ab.sh (artifact).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pgo_ab.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ab.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_090952Z_runtime-latency_a0b97e2`
