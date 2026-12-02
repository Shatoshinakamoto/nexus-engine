# 2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8 — NNS-8 duplex voice: barge-in, full transcript, idle 0 CPU (no lead silence)

- **Date (UTC) / duration:** 2026-12-02T04:46:50Z / 22.0 s
- **Requested by / task or thread:** NNS-8
- **Commit / branch / PR:** 7e2eed8a / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-duplex-real (integration test)
- **Machine:** cloud container

## What was tested and why

Full-duplex voice through ThalamusMux with Whisper on its own thread.

## How it was run

As the first attempt; Whisper fed whole utterances from the ears; clip starts as soon as the mouth speaks.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Ears wake latency p50 121 us, p99 340 us, max 1.4 ms over 120 packets while the TTS ran. Barge-in: speech at 320 ms, detected 460 ms, TTS stopped 17 ms later. Transcript: 'And so my fellow Americans! Ask not what your country can do for you. Ask what you can do for your country.' Idle receptors 0 ticks in 3 s. RSS 1,407 MiB loaded, 1,473 MiB idle.

passed 1, failed 0, skipped not counted; duration 22.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `7e2eed8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/duplex2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/duplex2.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8`
