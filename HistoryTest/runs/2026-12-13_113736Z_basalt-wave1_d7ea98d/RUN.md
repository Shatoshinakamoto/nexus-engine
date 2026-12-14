# 2026-12-13_113736Z_basalt-wave1_d7ea98d — Basalt wave 1 (BSL-1/2/5) cloud matrix: token identity and tokens/s on LCB smoke subset

- **Date (UTC) / duration:** 2026-12-13T11:37:36Z / not recorded
- **Requested by / task or thread:** thread: Plan Basalt speed optimizations
- **Commit / branch / PR:** d7ea98d8 / not recorded
- **Area / components under test:** basalt-wave1 (bench test)
- **Machine:** cloud container

## What was tested and why

BSL-1 suffix drafter, BSL-2 draft policy and BSL-5 epoch claim pool are exact (lossless) speed items. This run checks that each gives byte-identical greedy completions to the default and measures tokens/s against the default and against the existing prompt-lookup drafter. Also unit tests (22) and LCB harness tests (26).

## How it was run

Qwen2.5-Coder-1.5B-Instruct Q8_0 GGUF, native nexus-runtime serve (release), fresh server per config on loopback. LCB v6 test6.jsonl (sha256 bb4c364f...), smoke set (20 easy, seed 1), first 8 problems. gen: temperature 0, max-tokens 768, seed 0. Configs per rep in order: base (NEXUS_MATVEC_POOL=spin), lookup (NEXUS_SPECULATIVE=prompt-lookup), suffix (NEXUS_SPECULATIVE=suffix), suffixpol (+NEXUS_SPEC_POLICY=bucket), epoch (NEXUS_MATVEC_POOL=epoch); 3 reps. Compared with nexus_lcb.py speed (results/speed_*.json). 4 vCPU cloud box, nothing else running. Scripts results/run.sh and results/matrix.sh.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 120 candidate completions byte-identical to base (24/24 per config). Throughput ratio vs base r1/r2/r3: lookup 1.049/1.019/1.107, suffix 1.049/1.025/1.107, suffix+policy 1.108/1.085/1.300, epoch 1.048/0.986/1.107. Base runs first in each rep and is slow every time, so vs lookup in the same rep: suffix 1.000/1.006/1.000, suffix+policy 1.057/1.065/1.175, epoch 0.999/0.968/1.000. Base pass@1 25.0% (2/8, Wilson 7.2-59.1). Unit tests 22/22, LCB tests 26/26. Upstream check: 33 commits past the pin, none on wave 1 paths.

passed 3, failed 0, skipped not counted.

## Failures and analysis

none. Limits: 8 problems only (the plan gate needs the 100-problem standard set) and cloud only (gate also needs the PC, BSL-PC-1). Base drifted 6.4 -> 4.9 tok/s across reps (cloud noise).

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I scripts/lcb/nexus_lcb.py select --release test6.jsonl --difficulty easy --count 20 --seed 1 --out smoke.jsonl; head -8 smoke.jsonl > smoke8.jsonl; bash results/matrix.sh; python3 -I scripts/lcb/nexus_lcb.py speed --a base_r1.jsonl --b suffixpol_r1.jsonl

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/base_r1.gen.log`: log of the run
- `logs/logs/base_r1.server.log`: log of the run
- `logs/logs/base_r2.gen.log`: log of the run
- `logs/logs/base_r2.server.log`: log of the run
- `logs/logs/base_r3.gen.log`: log of the run
- `logs/logs/base_r3.server.log`: log of the run
- `logs/logs/epoch_r1.gen.log`: log of the run
- `logs/logs/epoch_r1.server.log`: log of the run
- `logs/logs/epoch_r2.gen.log`: log of the run
- `logs/logs/epoch_r2.server.log`: log of the run
- `logs/logs/epoch_r3.gen.log`: log of the run
- `logs/logs/epoch_r3.server.log`: log of the run
- `logs/logs/lookup_r1.gen.log`: log of the run
- `logs/logs/lookup_r1.server.log`: log of the run
- `logs/logs/lookup_r2.gen.log`: log of the run
- `logs/logs/lookup_r2.server.log`: log of the run
- `logs/logs/lookup_r3.gen.log`: log of the run
- `logs/logs/lookup_r3.server.log`: log of the run
- `logs/logs/suffix_r1.gen.log`: log of the run
- `logs/logs/suffix_r1.server.log`: log of the run
- `logs/logs/suffix_r2.gen.log`: log of the run
- `logs/logs/suffix_r2.server.log`: log of the run
- `logs/logs/suffix_r3.gen.log`: log of the run
- `logs/logs/suffix_r3.server.log`: log of the run
- `logs/logs/suffixpol_r1.gen.log`: log of the run
- `logs/logs/suffixpol_r1.server.log`: log of the run
- `logs/logs/suffixpol_r2.gen.log`: log of the run
- `logs/logs/suffixpol_r2.server.log`: log of the run
- `logs/logs/suffixpol_r3.gen.log`: log of the run
- `logs/logs/suffixpol_r3.server.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/base_r1.jsonl`: result file
- `results/results/base_r1.results.jsonl`: result file
- `results/results/base_r2.jsonl`: result file
- `results/results/base_r3.jsonl`: result file
- `results/results/epoch_r1.jsonl`: result file
- `results/results/epoch_r2.jsonl`: result file
- `results/results/epoch_r3.jsonl`: result file
- `results/results/lookup_r1.jsonl`: result file
- `results/results/lookup_r2.jsonl`: result file
- `results/results/lookup_r3.jsonl`: result file
- `results/results/matrix.sh`: result file
- `results/results/run.sh`: result file
- `results/results/speed_epoch_r1.json`: result file
- `results/results/speed_epoch_r2.json`: result file
- `results/results/speed_epoch_r3.json`: result file
- `results/results/speed_lookup_r1.json`: result file
- `results/results/speed_lookup_r2.json`: result file
- `results/results/speed_lookup_r3.json`: result file
- `results/results/speed_suffix_r1.json`: result file
- `results/results/speed_suffix_r2.json`: result file
- `results/results/speed_suffix_r3.json`: result file
- `results/results/speed_suffixpol_r1.json`: result file
- `results/results/speed_suffixpol_r2.json`: result file
- `results/results/speed_suffixpol_r3.json`: result file
- `results/results/suffix_r1.jsonl`: result file
- `results/results/suffix_r2.jsonl`: result file
- `results/results/suffix_r3.jsonl`: result file
- `results/results/suffixpol_r1.jsonl`: result file
- `results/results/suffixpol_r2.jsonl`: result file
- `results/results/suffixpol_r3.jsonl`: result file
- `results/results/upstream_status.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 17 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_113736Z_basalt-wave1_d7ea98d`
