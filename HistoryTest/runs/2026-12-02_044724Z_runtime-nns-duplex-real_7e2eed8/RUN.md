# 2026-12-02_044724Z_runtime-nns-duplex-real_7e2eed8 — NNS-8 duplex voice with 3 s of room silence first (speaking while listening)

- **Date (UTC) / duration:** 2026-12-02T04:47:24Z / 25.0 s
- **Requested by / task or thread:** NNS-8
- **Commit / branch / PR:** 7e2eed8a / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-duplex-real (integration test)
- **Machine:** cloud container

## What was tested and why

Same test with 3 s of silence before the clip, so the mouth keeps speaking while the ears listen.

## How it was run

Default NEXUS_NNS_DUPLEX_LEAD_S=3.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Mouth produced a chunk while the ears listened; ears wake p50 63 us, p99 323 us, max 2.3 ms over 150 packets. Barge-in: speech at 3,070 ms, detected 3,210 ms, TTS stopped 34 ms later. Full JFK transcript. Idle receptors 0 ticks in 3 s.

passed 1, failed 0, skipped not counted; duration 25.0 s.

## Failures and analysis

Parler-TTS tiny runs slower than real time on this 4 vCPU box (first 0.5 s chunk after about 3 s), so only one chunk fell inside the listening window.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `7e2eed8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/duplex3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/duplex3.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_044724Z_runtime-nns-duplex-real_7e2eed8`
