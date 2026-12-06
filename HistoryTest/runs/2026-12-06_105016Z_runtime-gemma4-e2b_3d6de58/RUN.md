# 2026-12-06_105016Z_runtime-gemma4-e2b_3d6de58 — runtime-gemma4-e2b

- **Date (UTC) / duration:** 2026-12-06T10:50:16Z / 16.2 s
- **Requested by / task or thread:** Build-full-native-NEXUS-runtime-NRT-3-Gemma-4-E2B
- **Commit / branch / PR:** 3d6de58ff014faef4120fc9e962c24e573b86cb9 / not recorded
- **Area / components under test:** runtime-gemma4-e2b (integration test)
- **Machine:** cloud container

## What was tested and why

Default load (the BF16 per_layer_model_proj re-quantised to Q8_0) against the float64 reference, to record the cost of that re-quantisation.

## How it was run

Bound stated before the run: 5e-3 of the logit range (an earlier unarchived check measured 1.8e-3) and the same argmax at every position.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 16.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3d6de58ff014` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gemma4_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_105016Z_runtime-gemma4-e2b_3d6de58`
