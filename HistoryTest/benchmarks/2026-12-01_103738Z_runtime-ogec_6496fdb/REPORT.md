# 2026-12-01_103738Z_runtime-ogec_6496fdb - OGEC-6b native TTS, Q8_0 decoder layers with f32 output heads: speed, SNR, Whisper-tiny WER, smaller decode context

- **Category:** media-speed
- **Date (UTC):** 2026-12-01T10:37:38Z
- **Machine:** cloud container
- **Commit / branch:** 6496fdb4928249414da08d0dec1d993922de85d7 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_103738Z_runtime-ogec_6496fdb](../../runs/2026-12-01_103738Z_runtime-ogec_6496fdb/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 228.1 s.

## What was measured and why

Same seed and sentences as the f32 runs; OGEC_TTS_PRECISION=q8 with the 9 output heads kept f32 (after run 100038Z broke end-of-speech). Plans 20:10:3, 43:20:3, 43:86:3 to measure how much the codec's left context costs now that the decoder step is faster.

## Setup

OGEC_TTS_PRECISION=q8, release build, 4 vCPU cloud container, CPU only, nothing else running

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
bash -c target/release/examples/ogec_tts_stream /home/user/ogecmodels/parler-tts-tiny /home/user/ogecmodels/whisper-tiny /home/user/ogecdata/tts5 42 20:10:3,43:20:3,43:86:3 -- "Hello there, how are you today?" "The weather is sunny and warm this afternoon." "Please remember to water the plants before you leave." | tee /home/user/ogecdata/tts5/stdout.jsonl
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
| `run/NOTES.md` | 808 | `81ac69b878913587` |
| `run/RUN.md` | 1853 | `54dd9e0fa83f5750` |
| `run/command.txt` | 421 | `72ef80bd22894b7c` |
| `run/environment.md` | 202 | `91d3ab534d19f255` |
| `run/logs/output.log` | 7679 | `f1fb40842749f5b2` |
| `run/logs/stdout.jsonl` | 7654 | `d6134e567e884472` |
| `run/results/stdout.jsonl` | 7654 | `d6134e567e884472` |
| `run/results/summary.txt` | 294 | `2802ea2008a61429` |

## How to reproduce

Check out commit `6496fdb49282` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_103738Z_runtime-ogec_6496fdb`
