# 2026-12-01_144858Z_runtime-deepseek-671b_169dfa6 — 671B prefill A/B on the owner's PC: page-in prefetch on vs off, batched vs token by token

- **Date (UTC) / duration:** 2026-12-01T14:48:58Z / not recorded
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-4 prefetch A/B)
- **Commit / branch / PR:** 169dfa6e / claude/project-thread-hn5ooy
- **Area / components under test:** runtime-deepseek-671b (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the NRT-4 parallel page-in prefetch (auto on for models larger than half the RAM) speeds up the 671B prefill from disk, batched and token by token.

## How it was run

Three runs on the owner's PC from A:\nexus-tests\671b-prefetch (run-all.ps1, run-watch.ps1, summarize.ps1): (a) batched with prefetch, (b) token by token (NEXUS_BATCHED_FORWARD=0) with prefetch, (c) batched with NEXUS_EXPERT_PREFETCH=0. Same prompt, greedy, NEXUS_LAYER_PROFILE=1, 40 GB private-memory and 1500 s limits. The numbers here are the ones the PC session reported to this thread; its raw logs stay on the PC in that folder and were not copied to the cloud.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

(a) batched + prefetch: 471.8 s to the first token, routed experts 543 s, peak 70.9 GB, disk 387 MB/s. (b) token by token + prefetch: no token in 1500 s, killed. (c) batched without prefetch: 346.3 s to the first token, routed experts 356 s, peak 86.4 GB, disk 423 MB/s. (a) and (c) both answered 'The capital of France is Paris.'

passed 2, failed 1, skipped not counted.

## Failures and analysis

Prefetch made both paths slower: the extra readers compete with the demand page faults on this drive instead of hiding them (36 % slower batched; token by token went from about 3 minutes in the earlier run to no token in 25 minutes). Batched without prefetch is still slower than the earlier token-by-token times (176-197 s), although the drive was about 1.3x slower this day. Product change: prefetch is now opt-in, and models larger than half the RAM prefill token by token unless NEXUS_BATCHED_FORWARD=1.

## Verdict: fail

The prefetch did not deliver the speed-up it was built for; correctness held (same answer).

## How to reproduce

On a PC with the 671B shards: build commit 169dfa6e in release, then run A:\nexus-tests\671b-prefetch\run-all.ps1 and summarize.ps1 -Tag <tag> for each tag.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_144858Z_runtime-deepseek-671b_169dfa6`
