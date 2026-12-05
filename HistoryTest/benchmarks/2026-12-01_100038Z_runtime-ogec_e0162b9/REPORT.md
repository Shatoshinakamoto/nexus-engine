# 2026-12-01_100038Z_runtime-ogec_e0162b9 - OGEC-6b native TTS with Q8_0 decoder weights: speed, SNR vs whole clip, Whisper-tiny WER

- **Category:** media-speed
- **Date (UTC):** 2026-12-01T10:00:38Z
- **Machine:** cloud container
- **Commit / branch:** e0162b918c9609e8027847cea30c09df4e3882ce / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_100038Z_runtime-ogec_e0162b9](../../runs/2026-12-01_100038Z_runtime-ogec_e0162b9/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2026.4 s.

## What was measured and why

Same command, seed, sentences and plans as the f32 runs 2026-12-01_035954Z / 094709Z, with OGEC_TTS_PRECISION=q8 (decoder linear layers quantised to GGML Q8_0 at load). Output is expected to differ slightly from f32 (different tokens); intelligibility judged by Whisper tiny WER.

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
bash -c target/release/examples/ogec_tts_stream /home/user/ogecmodels/parler-tts-tiny /home/user/ogecmodels/whisper-tiny /home/user/ogecdata/tts4 42 20:40:3,43:86:3,86:86:5 -- "Hello there, how are you today?" "The weather is sunny and warm this afternoon." "Please remember to water the plants before you leave." | tee /home/user/ogecdata/tts4/stdout.jsonl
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
| `run/NOTES.md` | 632 | `13d1e2522a4abde5` |
| `run/RUN.md` | 1851 | `8b9072ddfe0296bb` |
| `run/command.txt` | 421 | `0df76cc9e27facb1` |
| `run/environment.md` | 202 | `aaf1275c205c63ed` |
| `run/logs/output.log` | 7283 | `3a148c3f10a799f9` |
| `run/logs/stdout.jsonl` | 7258 | `106425d996b2dda9` |
| `run/results/stdout.jsonl` | 7258 | `106425d996b2dda9` |
| `run/results/summary.txt` | 295 | `827e592127522867` |

## How to reproduce

Check out commit `e0162b918c96` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_100038Z_runtime-ogec_e0162b9`
