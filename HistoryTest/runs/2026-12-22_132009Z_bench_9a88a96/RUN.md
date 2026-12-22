# 2026-12-22_132009Z_bench_9a88a96 — Evidence lines from real result records of Qwen2.5-0.5B, bound to the real model file (NBS-48)

- **Date (UTC) / duration:** 2026-12-22T13:20:09Z / 23.2 s
- **Requested by / task or thread:** thread: Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** 9a88a96e61e6a187e8b600ad040c56c06d26a5a7 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-bench evidence on the five real, signed result records that the benchmark adapters made on 2026-12-21 against the real nexus-runtime serving qwen2.5-0.5b-instruct-q4_k_m.gguf on this cloud container (GSM8K 100 items, MATH-500, BBH, MMLU-Pro, IFEval; hybrid Ed25519 + ML-DSA-65 signatures), with the real 491 MB model file given as --model-file. Shows that records from the real pipeline give lines, that each line's record_sha256 equals sha256sum of its record, that model_sha256 equals sha256sum of the model file (the content id in the records is a tree id of the same file), that the reference reader accepts the lines, that another file given as the model is refused with nothing printed, and that without the option the lines carry no model_sha256.

## How it was run

A scratch script outside the repository runs the built target/debug/nexus-bench of this commit; the script prints its own text at the top of the log. Records and model are in a scratch folder (made by scripts/real/nbs_adapters_real.sh earlier in this thread). No network, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (packages); exit code 0; duration 23.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run scripts/real/nbs_adapters_real.sh to make result records for a model file, then: nexus-bench evidence RECORDS --model-file MODEL > lines.jsonl && nexus-bench evidence-check lines.jsonl, and compare model_sha256 with sha256sum MODEL

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_132009Z_bench_9a88a96`
