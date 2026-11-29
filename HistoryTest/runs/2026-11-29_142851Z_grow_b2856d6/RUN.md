# 2026-11-29_142851Z_grow_b2856d6 — PC phase 2: 603B Coder-32B x22 MoE grown into .nxm; probe could not load it

- **Date (UTC) / duration:** 2026-11-29T14:28:51Z / not recorded
- **Requested by / task or thread:** grow-nxm-models thread
- **Commit / branch / PR:** b2856d6 / claude/project-thread-jh4n8n
- **Area / components under test:** grow (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Grow a real ~600B model on the owner's PC: 22 copies of Qwen2.5-Coder-32B-Instruct Q4_K_M as MoE experts (sparse up-cycling, k2), added to a .nxm v2.1 composite, then the 8-question llama-server answer probe against the 32B parent.

## How it was run

nexus-runtime grow (release, built on the PC from b2856d6) --plan big.json --out A:\nexus-tests\grow\big\coder32-x22-moe.gguf --into A:\nexus-tests\grow\big\family.nxm --store A:\nexus-tests\grow\store --root grow=A:\nexus-tests\grow --component-id coder32-x22. Probe: tests/real/production/live_grow_probe.py --extra '--device none -ngl 0' --threads 8 --timeout 3600; one retry with server stderr logged. Logs stay on the PC (A:\nexus-tests\grow\big).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Grow: exit 0 in 2h11m33s; 603,531,973,632 parameters (base 32,763,876,352), 64 layers, 22 experts, k2, function_preserving true; 835 tensors (771 passthrough, 64 re-encoded = routers, reencoded_detail empty); output 365,458,060,544 bytes, sha256 a71a40c163f689e8ca29bd99a6cd15167ffe16018af0ffee099b4a1003c6de37; nxm_generation 1, family.nxm 12,288 bytes. A: free 1,108.6 GB before, 478.7 GB after (another session wrote about 264 GB meanwhile). Probe: parent Coder-32B 8/8, load 32.8 s, 1.72 tok/s. 603B MoE: llama-server did not become ready (twice). Server log: CPU_REPACK buffer of 282,454,917,120 bytes could not be allocated (PC has 95.9 GB RAM + 64 GB pagefile). Peak working set before exit 143 MB. Not tried: --no-repack (mmap weights).

passed 2, failed 1, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The 600B file was built and linked correctly, but the probe could not load it on CPU because llama.cpp's repack buffer needs 282 GB of RAM; no answer score for the grown model yet.

## How to reproduce

Check out commit `b2856d6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_142851Z_grow_b2856d6`
