# 2026-12-01_094709Z_runtime-ogec_eae11a7 - OGEC-6b native TTS speed-up: same measurement as OGEC-6 with cross-attention K/V cached once per request

- **Category:** media-speed
- **Date (UTC):** 2026-12-01T09:47:09Z
- **Machine:** cloud container
- **Commit / branch:** eae11a749efde25b85b095242ba37b117df42268 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_094709Z_runtime-ogec_eae11a7](../../runs/2026-12-01_094709Z_runtime-ogec_eae11a7/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 547.7 s.

## What was measured and why

Same command, seed, sentences and plans as run 2026-12-01_035954Z_runtime-ogec_b7a33ae, after OGEC-6b (FastDecoder). Output must be unchanged (unit test shows bit-identical codes to candle generate); timings compared.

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
bash -c target/release/examples/ogec_tts_stream /home/user/ogecmodels/parler-tts-tiny /home/user/ogecmodels/whisper-tiny /home/user/ogecdata/tts3 42 20:40:3,43:86:3,86:86:5 -- "Hello there, how are you today?" "The weather is sunny and warm this afternoon." "Please remember to water the plants before you leave." | tee /home/user/ogecdata/tts3/stdout.jsonl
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
| `run/NOTES.md` | 736 | `71e505514282a1a6` |
| `run/RUN.md` | 1807 | `d1798e5d9cc96ae8` |
| `run/command.txt` | 421 | `0413d1e6c413eaa6` |
| `run/environment.md` | 202 | `1fe208f18fe0aeeb` |
| `run/logs/output.log` | 7481 | `0c646ba05012f73e` |
| `run/logs/stdout.jsonl` | 7456 | `035c9b3dd3914d95` |
| `run/results/stdout.jsonl` | 7456 | `035c9b3dd3914d95` |
| `run/results/summary.txt` | 294 | `b78ad7057a1e0d4d` |

## How to reproduce

Check out commit `eae11a749efd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_094709Z_runtime-ogec_eae11a7`
