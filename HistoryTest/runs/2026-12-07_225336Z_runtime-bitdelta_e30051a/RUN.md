# 2026-12-07_225336Z_runtime-bitdelta_e30051a — RTM-11 BitDelta gate: 1-bit delta of SmolLM2-135M-Instruct over its base, end to end

- **Date (UTC) / duration:** 2026-12-07T22:53:36Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e30051abbc0bc9b8aa52932a8f55ac2399d6d2e4 / not recorded
- **Area / components under test:** runtime-bitdelta (eval test)
- **Machine:** cloud container

## What was tested and why

scripts/real/bitdelta_lab.py: base + sign(delta) x scale for every linear layer vs the real fine-tune; scales per matrix / per row, mean|delta| or fitted to activations (Gram of each layer input on a separate calibration text)

## How it was run

/venv/bin/python scripts/real/bitdelta_lab.py --base smollm2-135m-base --tuned smollm2-135m-instruct --calib docs/features/peer-swarm.md --text docs/research/runtime-methods-brainstorm.md crates/nexus-swarm/src/advert.rs --tokens 512 (models from fetch_models.py, numpy 2.3.5, tokenizers 0.22.1)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Storage 1.0 (per matrix) or 1.023 (per row) bits per delta weight vs 16 BF16 / 8.5 Q8_0. KL to the real fine-tune (prose / code): base only 0.154 / 0.151; bitdelta 0.147 / 0.162; rows 0.141 / 0.150; calib 0.069 / 0.068; rows_calib 0.057 / 0.055 with top-1 agreement 0.849 / 0.834 and perplexity 33.18 vs 33.52 / 31.09 vs 31.79. Earlier rank-128 low-rank delta (run 2026-12-06_065233Z, ~7 bits per weight) reached KL 0.046-0.050. So activation-calibrated per-row 1-bit deltas give most of the low-rank quality at about 1/7 of its storage; the uncalibrated paper initialisation barely beats using the base alone.

passed 1, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

owner rule: build only what benchmarks show helps; this gates the RTM-11 loader overlay

## How to reproduce

Check out commit `e30051abbc0b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bitdelta.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/bitdelta.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_225336Z_runtime-bitdelta_e30051a`
