# 2026-12-08_202255Z_runtime-mirage_33249fe — Mirage CQ 2-bit codec: native re-quantisation vs released mirage.cact

- **Date (UTC) / duration:** 2026-12-08T20:22:55Z / 0.3 s
- **Requested by / task or thread:** Mirage vision thread
- **Commit / branch / PR:** 33249fe9e70fbeaab277aed758d0d248a3737eed (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mirage (unit test)
- **Machine:** cloud container

## What was tested and why

Is the native CQ (Cactus Quants) 2-bit codec in vision_mirage_cq.rs the same scheme as the released mirage.cact? Re-quantises the 60 encoder attention matrices from the float safetensors and compares them value by value with the dequantised 2-bit records of the released .cact file. Also carries the native outputs of run 2026-12-08_202237Z (artifacts) that that run did not copy.

## How it was run

nexus-mirage verify-cact --model <dir>

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

60 matrices, 4,521,984 weights; 248 (0.0055%) dequantise to a different level (max abs diff 9.9e-4), the rest are identical. The NumPy reference with float64 rotation was bit-exact on top_0 q_proj, so the few flips are f32 rounding of values sitting on a level boundary, not a scheme difference.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

target/release/nexus-mirage verify-cact --model <mirage dir>

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/native_outputs_of_run_202237Z/coco_231049.jpg.json`: other evidence
- `artifacts/native_outputs_of_run_202237Z/compare_coco_231049.jpg.json`: other evidence
- `artifacts/native_outputs_of_run_202237Z/compare_gray.png.json`: other evidence
- `artifacts/native_outputs_of_run_202237Z/compare_synth1.png.json`: other evidence
- `artifacts/native_outputs_of_run_202237Z/gray.png.json`: other evidence
- `artifacts/native_outputs_of_run_202237Z/synth1.png.json`: other evidence
- `artifacts/native_outputs_of_run_202237Z/synth1_from_nxm.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_202255Z_runtime-mirage_33249fe`
