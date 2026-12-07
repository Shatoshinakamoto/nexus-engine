# 2026-12-07_230606Z_runtime-nns-profile_970bb21 — NNS-10 decode profile on Qwen2.5 0.5B Q8_0: where fused hot-layer kernels could help

- **Date (UTC) / duration:** 2026-12-07T23:06:06Z / not recorded
- **Requested by / task or thread:** Neuro-Synaptic thread, NNS-10
- **Commit / branch / PR:** 970bb213f789e1613d6ebdfae04ab570070636f8 / not recorded
- **Area / components under test:** runtime-nns-profile (bench test)
- **Machine:** cloud container

## What was tested and why

Before building fused hot-layer kernels (NNS-10), measure how much decode time is outside the Q8_0 matvec kernel, i.e. the most any fusion of elementwise steps (norms, activation, RoPE, residual adds) could save.

## How it was run

perf record -F 999 -g (linux-tools 6.8 perf, user-space symbols) of nexus-runtime run qwen05-q8.nexus --prompt 'Tell me a long story about a dragon.' --max-tokens 200 --temp 0 on the 4 vCPU cloud box; perf report --no-children --sort symbol and --sort comm,dso. Default kernels (exact) and the default spin pool.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

36.8 tok/s. 69.6 % of samples in the Q8_0 exact kernel (q8_exact_tb), 17.4 % in spin_pool::worker outside the kernel (workers waiting at the per-projection barrier), 3.3 % spin_pool::dispatch, 2.5 % SHA-256 (model digest at load, not decode), 1.5 % batched prefill kernel, attention 0.9 %, everything else (norms, activations, sampler, confidence tracker, allocations) under about 3 % together. Threads: main 26 %, three pool workers 24 % each.

passed 1, failed 0, skipped not counted.

## Failures and analysis

No fault. Conclusion: fusing the elementwise steps can save at most about 3 % of decode, so fused hot-layer kernels are not worth their risk here; the levers are the matvec kernel itself (runtime-methods RTM-5/RTM-6) and barrier waiting in the spin pool (latency thread).

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `970bb213f789` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/perf_run.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/perf_dso.txt`: result file
- `results/perf_top.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_230606Z_runtime-nns-profile_970bb21`
