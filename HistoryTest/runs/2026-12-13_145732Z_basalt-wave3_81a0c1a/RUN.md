# 2026-12-13_145732Z_basalt-wave3_81a0c1a — BSL-9/10/12: expert tier trace replay, memory-capped A/B, exactness, unit tests

- **Date (UTC) / duration:** 2026-12-13T14:57:32Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 81a0c1af / not recorded
- **Area / components under test:** basalt-wave3 (bench test)
- **Machine:** cloud container

## What was tested and why

BSL-9 decaying hot-expert tier, BSL-10 profile warm start and BSL-12 union curve on Granite 4.0 H Tiny Q4_K_M (64 experts, top-6): hit rate vs LRU and DRV-5 on real routing traces, wall time under a 2,500 MB cgroup memory cap, token identity, unit tests

## How it was run

Traces: NEXUS_EXPERT_TRACE on 8 chat prompts (160 tokens) + one 900-token answer, NEXUS_KQUANT_NATIVE=1. Replay: examples/bsl9_tier_replay.rs --trace B|long --profile-trace A --slots 6,12,16,24,32 --promote 1|12 --half-life 32|128. A/B: cgroup v1 memory.limit 2500 MB, drop_caches, 120 tokens, tier off/on/release=0/900 MiB. Exactness: 80 tokens --json token ids, off vs tier+profile+release. Unit: cargo test --release -p nexus-runtime --lib -- expert_tier moe_union

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unit 8/8 pass. Token ids identical (80 tokens) with tier 400 MiB + profile + releases. Replay hit rate (places 12/24): long answer LRU 0.670/0.851, DRV-5 0.272/0.518, BSL-9(1,32) 0.697/0.864, +profile 0.698/0.865, Basalt values (12,128) 0.633/0.787; four short answers LRU 0.650/0.826, BSL-9 0.615/0.814. Memory-capped wall time: off 3.88/3.47 tok/s, tier 3.72/3.89, counts-only 4.10; major faults within 6 %. Union curve: real 31.2 vs formula 34.9 at R=8.

passed 8, failed 0, skipped not counted.

## Failures and analysis

No speed gain in the cloud (expected: Linux MADV_DONTNEED unmaps but leaves the page cache, which is LRU-like). Kept opt-in; PC check BSL-PC-3.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `81a0c1af` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/cgroup_ab.md`: result file
- `results/res/long.txt`: result file
- `results/res/off.ids`: result file
- `results/res/prof.json`: result file
- `results/res/replay.jsonl`: result file
- `results/res/tier.ids`: result file
- `results/res/trace_0.txt`: result file
- `results/res/trace_1.txt`: result file
- `results/res/trace_2.txt`: result file
- `results/res/trace_3.txt`: result file
- `results/res/trace_4.txt`: result file
- `results/res/trace_5.txt`: result file
- `results/res/trace_6.txt`: result file
- `results/res/trace_7.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_145732Z_basalt-wave3_81a0c1a`
