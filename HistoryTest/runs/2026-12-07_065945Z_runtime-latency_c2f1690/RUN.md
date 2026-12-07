# 2026-12-07_065945Z_runtime-latency_c2f1690 — Per-token heap allocations in greedy decode (SmolLM2 135M, Qwen2.5 0.5B Q8_0)

- **Date (UTC) / duration:** 2026-12-07T06:59:45Z / 8.0 s
- **Requested by / task or thread:** Find latency improvements (LAT-8 buffers)
- **Commit / branch / PR:** c2f1690c2f27e18df13bbdc9d5bf7c88a593a6a7 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Count per-token allocations before changing decode buffers (LAT-8 buffers part); owner rule: change only what measures as a real gain.

## How it was run

examples/alloc_lab.rs: counting global allocator; warm-up, then N=32 and 2N greedy tokens; per-token = [REDACTED:secret] / token difference; size classes by log2.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

SmolLM2: 1,376 allocs and 1.77 MB per token; Qwen: 1,129 allocs and 3.33 MB. About 30 per layer are 512-1023 B: the shard plan, item list, slot and result vectors of each pool dispatch (4 per matvec). Two per token are vocab-sized logits buffers. Estimate (not measured): small blocks are served from glibc's per-thread cache at roughly 15-40 ns each, so about 20-55 us per token, 0.2-0.9 % of a 6-13 ms decode step; the logits copy was already tried in the sampler (about 1 %, dropped 2026-12-07).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 8.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c2f1690c2f27` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065945Z_runtime-latency_c2f1690`
