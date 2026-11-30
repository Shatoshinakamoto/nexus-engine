# 2026-11-29_200000Z_ollama_df7b3cf — DeepSeek-V3-0324 671B as linked .nxm: digests, verify, plan, two sliced sweeps, memory hog

- **Date (UTC) / duration:** 2026-11-29T20:00:00Z / not recorded
- **Requested by / task or thread:** Big-model 600B .nxm thread
- **Commit / branch / PR:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Area / components under test:** ollama (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Public 671B model (MIT, unsloth Q4_K_M, 9 shards, 404 GB) wrapped as .nxm v2.1, checked against Hugging Face digests, verified, planned and loaded with slicing and dynamic slicing.

## How it was run

composite-create/verify --root dsv3=...; slice-plan --max-slice-mib 2048; slice-run --budget auto --workers 8 --sweeps 2; slice-run under a 48 GiB python memory hog with --min-free-mib 8192 --pressure-wait-s 600 --limit-slices 60

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\runs\671b (owner PC)` on 2026-11-30T03:54:05Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9/9 shard SHA-256 match HF; verify valid 64 min; 671,026,419,200 params, 1,025 tensors, 61 layers; 2 sweeps x 404 GB full coverage, 206/206 slices identical, peak in flight 19.8 GB of 30.7 GB; hog run 60 slices/131 GB, budget held, free RAM held at the floor

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

first hog run failed closed after the 30 s wait (F4, fixed: --pressure-wait-s); a duplicated plan step hit create_new on plan.json (harness, not product); disk slowed to ~0.07 GiB/s after ~1.3 TB of writes

## Verdict: pass

all product checks passed after F4

## How to reproduce

docs/qa/real-run/w8-600b.md items 4-10

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/deepseek-671b/04-slice-auto.summary.json`: log of the run
- `logs/deepseek-671b/run-671b-part2.sh`: log of the run
- `logs/deepseek-671b/run-671b.sh`: log of the run
- `logs/deepseek-671b/runs__671b__01-create.log`: log of the run
- `logs/deepseek-671b/runs__671b__02-verify.log`: log of the run
- `logs/deepseek-671b/runs__671b__03-plan.log`: log of the run
- `logs/deepseek-671b/runs__671b__04-slice-auto.log`: log of the run
- `logs/deepseek-671b/runs__671b__05-slice-pressure.log`: log of the run
- `logs/deepseek-671b/runs__671b__06-hog.log`: log of the run
- `logs/deepseek-671b/runs__671b__06-slice-pressure.json`: log of the run
- `logs/deepseek-671b/runs__671b__06-slice-pressure.log`: log of the run
- `logs/deepseek-671b/runs__671b__components.json`: log of the run
- `logs/deepseek-671b/runs__671b__failures.txt`: log of the run
- `logs/deepseek-671b/runs__671b__hf-digest-check.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_200000Z_ollama_df7b3cf`
