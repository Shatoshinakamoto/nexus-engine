# 2026-12-02_031536Z_runtime-nns-audio-real_9092b04 — NNS-11 exact streaming audio window reuse on Voxtral Mini 3B

- **Date (UTC) / duration:** 2026-12-02T03:15:36Z / not recorded
- **Requested by / task or thread:** NNS-11 delta reuse
- **Commit / branch / PR:** 9092b04f / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-audio-real (eval test)
- **Machine:** cloud container

## What was tested and why

A streaming client re-sends the growing clip; with the reuse caches on, 30 s windows whose log-mel values are unchanged reuse their tokens. Checks bit-identical tokens and time saved.

## How it was run

Cloud, 4 vCPU. Voxtral-Mini-3B-2507 Q4_K_M + Q8_0 mmproj (voxtral-mini-3b-gguf). Stream: jfk.wav (11 s, public domain) repeated 9 times with 0.5 s silence between (103.5 s); prefixes every 10 s (11 prefixes, 26 windows); encoded with reuse off, then on. Test tests/nns_audio_reuse_real.rs.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Off 354.5 s, on 181.9 s (1.95x), 12 of 26 windows reused, tokens identical: true. Only full windows repeat; the last, partly filled window changes with every prefix.

passed 1, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_REAL_VOXTRAL_GGUF=<voxtral gguf> NEXUS_REAL_AUDIO=<wav> cargo test --release -p nexus-runtime --test nns_audio_reuse_real -- --nocapture

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/audio.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_031536Z_runtime-nns-audio-real_9092b04`
