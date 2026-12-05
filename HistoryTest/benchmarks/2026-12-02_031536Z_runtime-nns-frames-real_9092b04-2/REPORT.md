# 2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2 - NNS-11 near-duplicate frame reuse: Qwen2-VL 2B, Big Buck Bunny 2 fps

- **Category:** quality-speed
- **Date (UTC):** 2026-12-02T03:15:36Z
- **Machine:** cloud container
- **Commit / branch:** 9092b04f / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2](../../runs/2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

All 20 encoded 185.3 s. tol 16: 0 reused; tol 24: 2/20, 1.08x, captions same 18/20; tol 32: 7/20, 1.47x, captions same 14/20. Token cosine of reused frames about 0.63 (Qwen2-VL tokens are per patch, so a shifted picture lines up badly), though most captions stay close.

passed 1, failed 0, skipped not counted.

## What was measured and why

Frame reuse on a dynamic-resolution vision model (Qwen2-VL), same clip at 2 frames per second.

## Setup

Cloud, 4 vCPU. Qwen2-VL-2B-Instruct Q8_0 + f16 mmproj (qwen2-vl-2b-gguf). Same 20 frames as the SmolVLM 2 fps run; tolerances 16, 24, 32.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
NEXUS_NNS_FRAME_TOLS=16,24,32 NEXUS_NNS_FRAME_MODELS=<cache>/qwen2-vl-2b-gguf/Qwen2-VL-2B-Instruct-Q8_0.gguf NEXUS_NNS_FRAMES=<video>/bbb2fps cargo test -q --release -p nexus-runtime --test nns_frame_reuse_real -- --nocapture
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
| `run/NOTES.md` | 437 | `d4856cab5e1b8048` |
| `run/RUN.md` | 1963 | `83ddfaeb4a173c14` |
| `run/command.txt` | 226 | `49f334b44718a31d` |
| `run/environment.md` | 144 | `0f2eccb2b75f39c2` |
| `run/logs/qwen2.log` | 7205 | `523a3e7145919a29` |
| `run/results/summary.txt` | 248 | `45d472e653436b29` |

## How to reproduce

NEXUS_NNS_FRAME_TOLS=16,24,32 NEXUS_NNS_FRAME_MODELS=<Qwen2-VL gguf> NEXUS_NNS_FRAMES=<2 fps frames> cargo test --release -p nexus-runtime --test nns_frame_reuse_real -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2`
