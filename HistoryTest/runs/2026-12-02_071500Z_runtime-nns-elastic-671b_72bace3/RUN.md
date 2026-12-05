# 2026-12-02_071500Z_runtime-nns-elastic-671b_72bace3 — DeepSeek 671B on the owner's PC: 2-bit sidecar build and verify; timing runs paused

- **Date (UTC) / duration:** 2026-12-02T07:15:00Z / 4700.0 s
- **Requested by / task or thread:** Neuro-Synaptic runtime (NNS-9 part 2, 671B sidecar)
- **Commit / branch / PR:** 72bace3f0df6fabdabb8b568eea83e3e6b34abf9 / 461
- **Area / components under test:** runtime-nns-elastic-671b (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Build and verify the Q2A sidecar for the 671B (fused Q4_0 split GGUF) on the owner's Windows PC, then time one prompt with elastic precision off vs budget 40 and 8 GiB reading cold experts from the sidecar.

## How it was run

Remote Control on the PC, detached worktree of main at 72bace3f on A:, cargo build --release -p nexus-runtime; nexus-runtime elastic sidecar --model <671B first shard> --out A:\nexus-tests\nns9-sidecar\ds671b.q2a; nexus-runtime elastic verify; run-all.ps1 steps a,b,c (same prompt and 40 GB / 1500 s limits as the 671b-prefetch run). Raw logs stay on the PC; numbers here are as the PC session reported them.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Sidecar: 14,848 experts, 367.8 GB of Q4_0 experts to 245.2 GB of Q2A, 3,341 s (56 min); peak working set 83.6 GB (cached model pages, Windows released none), private memory 1.45 GB. Verify: ok, 0 damaged, 591 s. Run a (off) stopped at 445 s by the owner's pause before any token; runs b and c not started.

passed 3, failed 0, skipped 3; duration 4700.0 s.

## Failures and analysis

No product failures. The working set filling to 83.6 of 96 GB is the Windows page-release gap fixed in PR #463. Timing comparison not obtained (paused at the owner's request to free the PC).

## Verdict: partial

Sidecar build and verify passed on the real 671B; the speed comparison it exists for was not run yet.

## How to reproduce

On the PC: A:\nexus-tests\nns9-sidecar\run-all.ps1 -Steps a,b,c (sidecar already built and verified).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_071500Z_runtime-nns-elastic-671b_72bace3`
