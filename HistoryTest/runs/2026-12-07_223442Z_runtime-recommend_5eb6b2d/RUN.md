# 2026-12-07_223442Z_runtime-recommend_5eb6b2d — RTM-3 + AR-19 predict-then-confirm recommender: unit tests + 7 real models + tamper cases

- **Date (UTC) / duration:** 2026-12-07T22:34:42Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5eb6b2d5de53137ec23f419e7d81e90d488c243d / not recorded
- **Area / components under test:** runtime-recommend (eval test)
- **Machine:** cloud container

## What was tested and why

fit_recommend.rs posterior/prediction/ranking/frozen confirmation; nexus-fit --recommend/--confirm on signed cards from real bench runs

## How it was run

cargo test --release -p nexus-runtime --lib fit_recommend; python3 -I tests/real/runtime/fit_recommend_real.py --bin target/release --work <tmp> --model smol_q8/qwen_q8/qwen_q4/smol_f16/smol_q4/granite_q8/qwen35_q8 --discovery smol_q8,qwen_q8 --discovery qwen_q8 --discovery smol_q8 (4 vCPU cloud, 3 reps x 48 tokens)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unit 4/4 pass. 19 of 21 measured speeds inside the 80% interval. Held-out mean |error| 15.5% (2 discovery models), 15.8% (qwen only), 28.1% (smol only); worst 51.4% (SmolLM2-135M F16 underpredicted: tiny model not memory-bound). Shortlist head under speed-heavy knobs: SmolLM2 variants. Frozen confirm honest run: baseline smol_q8 vs nominee smol_q4, median ratio 1.063 but one pair 0.893 -> keep-baseline (worst-pair limit). Tamper cases short/reuse_discovery/edited_plan/swapped all keep-baseline with the expected reasons.

passed 9, failed 0, skipped not counted.

## Failures and analysis

none; 2 measurements outside the interval (smol_f16 in two discovery sets)

## Verdict: pass

No reason recorded.

## How to reproduce

see command and docs/features/fit-predictor.md section 2b

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/conf0_smol_q4.json`: other evidence
- `artifacts/conf0_smol_q8.json`: other evidence
- `artifacts/conf1_smol_q4.json`: other evidence
- `artifacts/conf1_smol_q8.json`: other evidence
- `artifacts/conf2_smol_q4.json`: other evidence
- `artifacts/conf2_smol_q8.json`: other evidence
- `artifacts/machine.json`: other evidence
- `artifacts/measured_granite_q8.json`: other evidence
- `artifacts/measured_qwen35_q8.json`: other evidence
- `artifacts/measured_qwen_q4.json`: other evidence
- `artifacts/measured_qwen_q8.json`: other evidence
- `artifacts/measured_smol_f16.json`: other evidence
- `artifacts/measured_smol_q4.json`: other evidence
- `artifacts/measured_smol_q8.json`: other evidence
- `artifacts/model_granite_q8.json`: other evidence
- `artifacts/model_qwen35_q8.json`: other evidence
- `artifacts/model_qwen_q4.json`: other evidence
- `artifacts/model_qwen_q8.json`: other evidence
- `artifacts/model_smol_f16.json`: other evidence
- `artifacts/model_smol_q4.json`: other evidence
- `artifacts/model_smol_q8.json`: other evidence
- `artifacts/plan.json`: other evidence
- `artifacts/plan_tampered.json`: other evidence
- `artifacts/summary.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real_stdout.log`: log of the run
- `logs/unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_223442Z_runtime-recommend_5eb6b2d`
