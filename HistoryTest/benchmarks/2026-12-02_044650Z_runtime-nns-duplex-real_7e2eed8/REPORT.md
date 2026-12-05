# 2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8 - NNS-8 duplex voice: barge-in, full transcript, idle 0 CPU (no lead silence)

- **Category:** other
- **Date (UTC):** 2026-12-02T04:46:50Z
- **Machine:** cloud container
- **Commit / branch:** 7e2eed8a / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8](../../runs/2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8/RUN.md)
- **Entry made:** 2026-12-02T06:22:44Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Ears wake latency p50 121 us, p99 340 us, max 1.4 ms over 120 packets while the TTS ran. Barge-in: speech at 320 ms, detected 460 ms, TTS stopped 17 ms later. Transcript: 'And so my fellow Americans! Ask not what your country can do for you. Ask what you can do for your country.' Idle receptors 0 ticks in 3 s. RSS 1,407 MiB loaded, 1,473 MiB idle.

passed 1, failed 0, skipped not counted; duration 22.0 s.

## What was measured and why

Full-duplex voice through ThalamusMux with Whisper on its own thread.

## Setup

As the first attempt; Whisper fed whole utterances from the ears; clip starts as soon as the mouth speaks.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
NEXUS_REAL_WHISPER_DIR=<whisper-tiny> NEXUS_REAL_PARLER_DIR=<parler-tts-tiny> NEXUS_REAL_AUDIO=<jfk.wav> cargo test -q --release -p nexus-runtime --test nns_duplex_voice_real -- --nocapture (before the lead-silence setting existed: no silence)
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
| `run/NOTES.md` | 202 | `cb5dd35b16bd81fe` |
| `run/RUN.md` | 1981 | `f08c6f0e8354e287` |
| `run/command.txt` | 244 | `9daa5409c1ec2d60` |
| `run/environment.md` | 142 | `f6f9848f7ea5a9a2` |
| `run/logs/duplex2.log` | 1366 | `858ea61488a455b7` |
| `run/results/duplex2.json` | 652 | `959504a62ab12f23` |
| `run/results/summary.txt` | 238 | `98e8e774a8b3cbcf` |

## How to reproduce

Check out commit `7e2eed8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8`
