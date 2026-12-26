# 2026-12-26_164220Z_distil-effect_64beeaf — Public benchmarks without and with the adapter of the kept pilot lesson: worse at maths

- **Date (UTC) / duration:** 2026-12-26T16:42:20Z / 6292.0 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 64beeaf8327383be8421892536a6d1c4bfdcdc51 / not recorded
- **Area / components under test:** distil-effect (eval test)
- **Machine:** cloud container

## What was tested and why

Gate dst_effect_real.sh (plan row DST-8) on the adapter of run 2026-12-22_125605Z_distil_a4f105a: Qwen2.5-0.5B-Instruct Q4_K_M as the student, taught maths by Qwen2.5-1.5B-Instruct Q4_K_M. 100 GSM8K and 100 BIG-Bench Hard questions, each asked without and with the adapter.

## How it was run

nexus-runtime built from e692ed2e serves the model on 127.0.0.1; nexus-distil, nexus-bench and nexus-share are debug builds of this commit's code. 4 processor cores, no GPU, other jobs beside it, so the seconds in the samples say nothing about speed.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

GSM8K: 51 of 100 right before, 38 after; 6 gained, 19 lost, verdict worse. BIG-Bench Hard: 26 before, 26 after; 9 gained, 9 lost, no clear difference. The mean answer to a GSM8K question went from 299 to 247 tokens. Every check of the gate held: the lesson, the adapter in use, the record, its audit, and the plain model's unchanged score.

passed 5, failed 0, skipped not counted; duration 6292.0 s.

## Failures and analysis

None of the gate. The finding about the lesson: it had lowered the held-out loss by 14 percent and was kept, with 12 and 13 right answers of 20. It learned the short wording of the rows (text: reference). Plan row DST-16 follows it up.

## Verdict: pass

The gate's checks all held (exit code 0). The verdict is about the gate; the lesson itself made the student worse.

## How to reproduce

Check out commit `64beeaf83273` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/samples/after-bbh/result.unsigned.json`: other evidence
- `artifacts/samples/after-bbh/samples.jsonl`: other evidence
- `artifacts/samples/after-bbh/summary.json`: other evidence
- `artifacts/samples/after-gsm8k/result.unsigned.json`: other evidence
- `artifacts/samples/after-gsm8k/samples.jsonl`: other evidence
- `artifacts/samples/after-gsm8k/summary.json`: other evidence
- `artifacts/samples/before-bbh/result.unsigned.json`: other evidence
- `artifacts/samples/before-bbh/samples.jsonl`: other evidence
- `artifacts/samples/before-bbh/summary.json`: other evidence
- `artifacts/samples/before-gsm8k/result.unsigned.json`: other evidence
- `artifacts/samples/before-gsm8k/samples.jsonl`: other evidence
- `artifacts/samples/before-gsm8k/summary.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run100.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/out/after-bbh.json`: result file
- `results/out/after-gsm8k.json`: result file
- `results/out/before-bbh.json`: result file
- `results/out/before-gsm8k.json`: result file
- `results/out/effect.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164220Z_distil-effect_64beeaf`
