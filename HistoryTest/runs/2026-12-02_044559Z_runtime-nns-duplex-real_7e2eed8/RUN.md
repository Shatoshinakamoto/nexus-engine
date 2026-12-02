# 2026-12-02_044559Z_runtime-nns-duplex-real_7e2eed8 — NNS-8 duplex voice, first attempt (Whisper inside the ears receptor)

- **Date (UTC) / duration:** 2026-12-02T04:45:59Z / 26.0 s
- **Requested by / task or thread:** NNS-8
- **Commit / branch / PR:** 7e2eed8a / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-duplex-real (integration test)
- **Machine:** cloud container

## What was tested and why

Full-duplex voice through ThalamusMux: Parler-TTS tiny speaks while the streaming VAD and Whisper tiny listen; barge-in cancels the speech.

## How it was run

One session, receptors mouth (text) and ears (audio, VAD; Whisper ran inside it). JFK clip (11 s) fed as 100 ms packets at real-time pace once the mouth produced its first chunk.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Barge-in worked: VAD detected speech at 460 ms, the TTS stopped 55 ms later (cancelled). Transcript held only the first utterance ('And so my fellow Americans!'); idle receptor threads used 70 ticks in 3 s.

passed 0, failed 1, skipped not counted; duration 26.0 s.

## Failures and analysis

Test design fault: it stopped collecting after the first utterance, so the ears were still transcribing later utterances during the idle window, and Whisper inside the ears receptor would hold up audio packets. Fixed by giving Whisper its own thread and waiting for every utterance.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `7e2eed8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/duplex1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_044559Z_runtime-nns-duplex-real_7e2eed8`
