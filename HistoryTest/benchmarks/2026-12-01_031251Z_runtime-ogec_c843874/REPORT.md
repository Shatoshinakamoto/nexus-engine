# 2026-12-01_031251Z_runtime-ogec_c843874 - OGEC-4 MusicGen streaming: first-audio latency and stream fidelity, real musicgen-small, CPU

- **Category:** media-speed
- **Date (UTC):** 2026-12-01T03:12:51Z
- **Machine:** cloud container
- **Commit / branch:** c8438748955aae5abad8cfac617f83f8a1349720 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_031251Z_runtime-ogec_c843874](../../runs/2026-12-01_031251Z_runtime-ogec_c843874/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 766.9 s.

## What was measured and why

Spec 3.3 streaming audio and claim OGEC-C6 (first audio fast): time to the first audio chunk vs the whole clip, total time, and how close the joined chunked stream is to the one-shot codec decode (SNR), for several chunk / left-context / lookahead plans; plus a cancel run that stops after the first chunk.

## Setup

facebook/musicgen-small (CC-BY-NC, licence opt-in by the owner 2026-12-01), native candle CPU, 8 s clips, seed 42, temperature 1.0, top-k 250, two fixed prompts. Plans in 20 ms frames chunk:context:lookahead = 25:0:0, 25:25:3, 25:100:5, 50:150:5. The token stream is identical across runs (same seed), so SNR isolates the decode difference. 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v1045 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
bash -c target/release/examples/ogec_music_stream /home/user/ogecmodels/musicgen-small /home/user/ogecdata/run4 8 42 25:0:0,25:25:3,25:100:5,50:150:5 -- "calm piano melody with soft strings" "upbeat electronic dance track with drums" | tee /home/user/ogecdata/run4/stdout.jsonl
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

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 1100 | `83c7d7340b882285` |
| `run/RUN.md` | 2170 | `4ff2dc6e57b5475e` |
| `run/command.txt` | 341 | `7ffada5ec5933bb7` |
| `run/environment.md` | 202 | `d4220f1ba39d05f9` |
| `run/logs/output.log` | 4462 | `01159dbeb58cec90` |
| `run/logs/stdout.jsonl` | 4462 | `01159dbeb58cec90` |
| `run/results/summary.txt` | 294 | `8b109edda4428ae7` |

## How to reproduce

cargo build --release -p nexus-runtime --example ogec_music_stream; target/release/examples/ogec_music_stream <musicgen-small> <out> 8 42 25:0:0,25:25:3,25:100:5,50:150:5 -- <prompts>

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_031251Z_runtime-ogec_c843874`
