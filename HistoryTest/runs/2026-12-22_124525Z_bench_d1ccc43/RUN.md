# 2026-12-22_124525Z_bench_d1ccc43 — Hardware export from real result records of Qwen2.5-0.5B (NBS-55)

- **Date (UTC) / duration:** 2026-12-22T12:45:25Z / 0.1 s
- **Requested by / task or thread:** thread: Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** d1ccc4335c840ff7453aefd9d155da08e72b047f / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-bench host export on the five real, signed result records that the benchmark adapters made on 2026-12-21 against the real nexus-runtime serving qwen2.5-0.5b-instruct-q4_k_m.gguf on this cloud container (GSM8K, MATH-500, BBH, MMLU-Pro, IFEval; real usage facts). Shows that records from the real pipeline pass through the export and its reference reader, and that the default 100-item limit leaves the 60-item IFEval run out until the caller allows it.

## How it was run

Built binary target/debug/nexus-bench from this commit; records in a scratch folder outside the repository (made by scripts/real/nbs_adapters_real.sh earlier in this thread); one host, hardware class cpu-cloud; no network, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run scripts/real/nbs_adapters_real.sh to make result records, then: nexus-bench host export RECORDS --out hardware.json && nexus-bench host export-check hardware.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_124525Z_bench_d1ccc43`
