# 2026-12-02_031536Z_runtime-nns-frames-real_9092b04 - NNS-11 near-duplicate frame reuse: SmolVLM-256M, Big Buck Bunny 10 s clip

- **Category:** quality-speed
- **Date (UTC):** 2026-12-02T03:15:36Z
- **Machine:** cloud container
- **Commit / branch:** 9092b04f / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-02_031536Z_runtime-nns-frames-real_9092b04](../../runs/2026-12-02_031536Z_runtime-nns-frames-real_9092b04/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

2 fps, tolerances 2/4/8: 0 of 20 frames reused (every frame has a patch that moved by 19-25 on average). 10 fps (all encoded 147.2 s): tol 8 reused 0/100; tol 16 reused 30/100, 1.36x, token cosine min 0.960 (mean of reused 0.985), captions same 83/100 (differences are word order or one noun); tol 32 reused 82/100, 5.50x, cosine min 0.940, captions same 35/100.

passed 2, failed 0, skipped not counted.

## What was measured and why

How many video frames reuse a neighbour's soft tokens at each patch tolerance, time saved, token similarity and whether short greedy captions change.

## Setup

Cloud, 4 vCPU. Clip: Big Buck Bunny 10 s 360p test file (CC BY 3.0 Blender Foundation; sha256 77145c94c11f3754207499158df22406e1fe7635553c1c86dc5e881dfeb32016; not committed), frames extracted with ffmpeg -vf fps=2 (20 frames) and fps=10 (100 frames), 640x360 PNG. Model SmolVLM-256M-Instruct Q8_0 + f16 mmproj (scripts/real/fetch_models.py smolvlm-256m-gguf). Test tests/nns_frame_reuse_real.rs; captions: 'Describe this picture in one short sentence.', 16 greedy tokens.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
NEXUS_NNS_FRAME_MODELS=<cache>/smolvlm-256m-gguf/SmolVLM-256M-Instruct-Q8_0.gguf NEXUS_NNS_FRAMES=<video>/bbb2fps cargo test -q --release -p nexus-runtime --test nns_frame_reuse_real -- --nocapture; NEXUS_NNS_FRAME_TOLS=8,16,32 (same) NEXUS_NNS_FRAMES=<video>/bbb10fps
```

## Key measurements

No numbers were found automatically; read the summary above and the raw data.

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

none

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 435 | `2d5b1ce30bc0d47f` |
| `run/RUN.md` | 2482 | `dac1fd6da4ce5bd0` |
| `run/command.txt` | 269 | `a31d509bccb8a315` |
| `run/environment.md` | 142 | `3708b84950ae76ff` |
| `run/logs/smol10.log` | 27410 | `95c4434af68552a4` |
| `run/logs/smol2.log` | 6401 | `a20439387a91a46c` |
| `run/results/summary.txt` | 246 | `d498a402ceb2f619` |

## How to reproduce

NEXUS_NNS_FRAME_TOLS=8,16,32 NEXUS_NNS_FRAME_MODELS=<SmolVLM gguf> NEXUS_NNS_FRAMES=<frames folder> cargo test --release -p nexus-runtime --test nns_frame_reuse_real -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-02_031536Z_runtime-nns-frames-real_9092b04`
