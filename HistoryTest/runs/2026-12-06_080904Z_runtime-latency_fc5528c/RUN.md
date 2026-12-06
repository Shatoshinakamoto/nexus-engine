# 2026-12-06_080904Z_runtime-latency_fc5528c — LAT-12: latency fast paths on the Windows PC (base 6318e3e1 vs fc5528c6, spin vs rayon)

- **Date (UTC) / duration:** 2026-12-06T08:09:04Z / not recorded
- **Requested by / task or thread:** Find latency improvements across source code
- **Commit / branch / PR:** fc5528c664bb46bd666636cdc36e07423ca83169 / not recorded (test harness at fc5528c664bb46bd666636cdc36e07423ca83169)
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Confirms the LAT spin worker pool, parallel exact attention, top-k select and BPE rank cache on Windows (park/wake behaviour differs from Linux), and that tokens stay identical.

## How it was run

Two detached worktrees on A: (base 6318e3e1, new fc5528c6), cargo build --release --example latency_lab, models SmolLM2 135M Q8_0 and Qwen2.5 0.5B Q8_0 from A:, latency_lab <model> 3 per build, NEXUS_MATVEC_POOL=rayon for the third column, LAT_ONLY=pool, then cargo test --release -p nexus-runtime -p nexus-ternary-kernels --lib on new.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Spin pool new vs base: SmolLM2 decode 1.53x, long-context decode 2.16x, 1578-token prefill 3.7x; Qwen 0.5B decode 1.35x, long 1.73x, 1579-token prefill 2.3x. Pool dispatch 1.5-2.3 us vs 9.5-42.5 us. Same token ids everywhere. Unit tests 916+52 passed, 0 failed.

passed 968, failed 0, skipped 5.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `fc5528c664bb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc-results.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_080904Z_runtime-latency_fc5528c`
