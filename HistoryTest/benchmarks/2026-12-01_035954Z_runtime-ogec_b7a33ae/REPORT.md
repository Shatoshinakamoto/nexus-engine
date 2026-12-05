# 2026-12-01_035954Z_runtime-ogec_b7a33ae - OGEC-6 native streaming TTS (Parler-TTS tiny): first audio, RTF, SNR vs whole clip, Whisper-tiny WER, cancel

- **Category:** media-speed
- **Date (UTC):** 2026-12-01T03:59:54Z
- **Machine:** cloud container
- **Commit / branch:** b7a33ae76fe1cc8c41d99d8b9117a104ec54c5f8 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_035954Z_runtime-ogec_b7a33ae](../../runs/2026-12-01_035954Z_runtime-ogec_b7a33ae/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 584.7 s.

## What was measured and why

Native Parler-TTS tiny engine (ogec_tts.rs) on 3 benign sentences, seed 42, temperature 1.0: whole clip, three streaming plans (20:40:3, 43:86:3, 86:86:5 DAC frames) and a cancel run; intelligibility by native Whisper tiny WER (speech::score_pair).

## Setup

release build, 4 vCPU cloud container, CPU only, nothing else running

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
bash -c target/release/examples/ogec_tts_stream /home/user/ogecmodels/parler-tts-tiny /home/user/ogecmodels/whisper-tiny /home/user/ogecdata/tts2 42 20:40:3,43:86:3,86:86:5 -- "Hello there, how are you today?" "The weather is sunny and warm this afternoon." "Please remember to water the plants before you leave." | tee /home/user/ogecdata/tts2/stdout.jsonl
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
| `run/NOTES.md` | 1266 | `0c7f64eb9f997183` |
| `run/RUN.md` | 1842 | `3675a9a85f69ad88` |
| `run/command.txt` | 421 | `7b31ac8bf47c9e09` |
| `run/environment.md` | 202 | `471945a6f4e3515e` |
| `run/logs/output.log` | 7490 | `5e12163065feaa22` |
| `run/logs/stdout.jsonl` | 7465 | `c19e4eefd2e45deb` |
| `run/results/stdout.jsonl` | 7465 | `c19e4eefd2e45deb` |
| `run/results/summary.txt` | 294 | `e6b50134cbaea17e` |

## How to reproduce

Check out commit `b7a33ae76fe1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_035954Z_runtime-ogec_b7a33ae`
