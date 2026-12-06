# 2026-12-06_062909Z_weightpack-baselines_a55595d — Compression controls and arena head-to-head on real weights

- **Date (UTC) / duration:** 2026-12-06T06:29:09Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a55595d559a8df032120733a2443e3013283af33 (plus uncommitted changes) / not recorded
- **Area / components under test:** weightpack-baselines (bench test)
- **Machine:** cloud container

## What was tested and why

zlib9/xz6/zstd19/zstd19+byte-shuffle controls on 8 real model files (byte-exact checks) and arena-nexus-engine NXME / NXMC rank predictors on a 10 MB Qwen2.5-0.5B layer-10 slice

## How it was run

scripts/real/weightpack_baselines.py from a venv with zstandard 0.25.0; arena Python codecs at arena commit 8b2e3b1 run from its trusted checkout

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Strongest control vs NXWP fast mode (run 2026-12-06_062345Z_weightpack-bench_a55595d): Qwen BF16 zstd+shuffle 0.6762 vs NXWP 0.6633; SmolLM BF16 0.6762 vs 0.6638; f16 gguf 0.6704 vs 0.6595; Q8_0 0.9472 vs 0.9256; Q4_K_M 0.9667 vs 0.9426; stories15M F32 0.6693 vs 0.5153; stories15M q8_0 xz6 0.4998 vs 0.3857; stories15M q4_0 xz6 0.4411 vs 0.4759 (NXWP loses here). Arena on the 10.55 MB slice: NXME 7,038,236 B (encode 33.8 s, decode 14.3 s = 0.74 MB/s); NXMC model_matrix/adaptive 7,009,143 B (510 s / 791 s encode); NXWP Bf16C 7,007,730 B.

passed 3, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a55595d559a8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/arena-adaptive.log`: log of the run
- `logs/arena-nxme.log`: log of the run
- `logs/arena-small.log`: log of the run
- `logs/baselines.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_062909Z_weightpack-baselines_a55595d`
