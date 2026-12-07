# 2026-12-07_193650Z_runtime-pc-pass_975f1bb - PC pass: kernel modes, auto exact pick, speculation, fit predictor (Ryzen 9 5900X)

- **Category:** token-speed
- **Date (UTC):** 2026-12-07T19:36:50Z
- **Machine:** user PC (Windows)
- **Provenance:** measured: the numbers come from the source run, executed on the machine named above
- **Commit / branch:** 975f1bbe9d07fb182d42d9f3790de8ef91f906c8 / not recorded
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-12-07_193650Z_runtime-pc-pass_975f1bb](../../runs/2026-12-07_193650Z_runtime-pc-pass_975f1bb/RUN.md)
- **Entry made:** 2026-12-07T20:04:40Z by `scripts/bench_archive.py add`

## Summary in plain words

Checks: exact==classic tokens 3/3 models (pass); fast==classic tokens 3/3 (pass); speculation same tokens in every row (pass); fit predictor calibrated error <=5.2 % (pass); kernel-pick stable pick 3/3 (FAIL: picked 1, 0, rows with timings within 6 %).

passed 4, failed 1, skipped not counted; duration 1126.0 s.

## What was measured and why

The four PC checks listed in RUNTIME-METHODS-PLAN.md section 5: kernel modes on real models, NEXUS_EXACT_TRANSPOSED_HSUM auto pick, prompt-lookup/adaptive/early-exit speculation, fit predictor.

## Setup

Remote Control session on the owner's PC, detached worktree of main 975f1bbe on A:, release build, CPU only; cpu_kernels_real.py, nexus-fit --kernel-pick x3, exact_hsum_ab.py --settings 0,1,rows,auto --no-prefill, spec_remeasure.py --reps 3, fit_predict_real.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 63.7 | tok/s | logs/report.log | qwen2.5-0.5b-instruct-q8_0.gguf          [0] decode 63.72 tok/s  [1] decode 64.71 tok/s  [rows] decode 58.66 tok/s  [auto] decode 65.06 tok/s  same=True |
| tokens_per_s | 64.7 | tok/s | logs/report.log | qwen2.5-0.5b-instruct-q8_0.gguf          [0] decode 63.72 tok/s  [1] decode 64.71 tok/s  [rows] decode 58.66 tok/s  [auto] decode 65.06 tok/s  same=True |
| tokens_per_s | 58.7 | tok/s | logs/report.log | qwen2.5-0.5b-instruct-q8_0.gguf          [0] decode 63.72 tok/s  [1] decode 64.71 tok/s  [rows] decode 58.66 tok/s  [auto] decode 65.06 tok/s  same=True |
| tokens_per_s | 65.1 | tok/s | logs/report.log | qwen2.5-0.5b-instruct-q8_0.gguf          [0] decode 63.72 tok/s  [1] decode 64.71 tok/s  [rows] decode 58.66 tok/s  [auto] decode 65.06 tok/s  same=True |
| tokens_per_s | 193.9 | tok/s | logs/report.log | SmolLM2-135M-Instruct-Q8_0.gguf          [0] decode 193.87 tok/s  [1] decode 179.88 tok/s  [rows] decode 184.47 tok/s  [auto] decode 209.13 tok/s  same=True |
| tokens_per_s | 179.9 | tok/s | logs/report.log | SmolLM2-135M-Instruct-Q8_0.gguf          [0] decode 193.87 tok/s  [1] decode 179.88 tok/s  [rows] decode 184.47 tok/s  [auto] decode 209.13 tok/s  same=True |
| tokens_per_s | 184.5 | tok/s | logs/report.log | SmolLM2-135M-Instruct-Q8_0.gguf          [0] decode 193.87 tok/s  [1] decode 179.88 tok/s  [rows] decode 184.47 tok/s  [auto] decode 209.13 tok/s  same=True |
| tokens_per_s | 209.1 | tok/s | logs/report.log | SmolLM2-135M-Instruct-Q8_0.gguf          [0] decode 193.87 tok/s  [1] decode 179.88 tok/s  [rows] decode 184.47 tok/s  [auto] decode 209.13 tok/s  same=True |
| read_throughput | 47 | GB/s | logs/report.log | probe: 46.97 GB/s, knee 2 threads, cores 24 |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Measure it with `nexus-ollama energy-measure --out results/energy.json -- <command>` (Linux RAPL, when readable) or pass a wall-meter reading with --energy (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

kernel-pick unstable on this PC: the three variants are within noise on a memory-bound 64 MiB matvec, so the 3 % tie guard is too small. int8 mode changed tokens on 2 of 3 models (known, int8 is lossy) and was slower than classic on SmolLM2 Q8_0.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 1288 | `4dc8fa7f37558c59` |
| `run/RUN.md` | 2478 | `2da0d3cd8c366934` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 136 | `54ed3a00b36ce2e6` |
| `run/logs/report.log` | 5178 | `398f9a94ee2cc32f` |
| `run/results/summary.txt` | 373 | `cc46e77823c65cde` |

## How to reproduce

See command list in the log; python -I tests/real/runtime/<script>.py --models <A: models> --runtime <target>/release/nexus-runtime.exe ...

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-07_193650Z_runtime-pc-pass_975f1bb`
