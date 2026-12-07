# 2026-12-07_221933Z_runtime-voice-cascade_a8cfb94 — UNX-RUN-07 voice cascade live: Whisper-tiny -> Qwen2.5-0.5B Q8_0 -> VITS

- **Date (UTC) / duration:** 2026-12-07T22:19:33Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a8cfb94003acba6efe31428941ca37a6649d4a72 / not recorded
- **Area / components under test:** runtime-voice-cascade (e2e test)
- **Machine:** cloud container

## What was tested and why

POST /v1/nexus/voice/cascade/run (working tree on top of the commit: new voice_cascade_run.rs) with a spoken question, a LibriSpeech recording and hostile requests

## How it was run

python3 -I tests/real/production/live_voice_cascade.py --bin target/release/nexus-runtime --librispeech <LibriSpeech folder> --out-wav answer.wav

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9/9 checks. Spoken question transcribed exactly (WER 0), Qwen answered 'The capital city of France is Paris.', VITS spoke it (114 KB WAV); stages 1.47 s / 1.12 s / 1.04 s. Answer heard back WER 0.29 ('Francis Paris'). LibriSpeech 1089-134686-0001 WER 0.125. Five hostile requests refused before any engine ran; an unknown model got the chat stage's own 404.

passed 9, failed 0, skipped not counted.

## Failures and analysis

Two earlier attempts in this session failed on the test script, not the route: the TTS call used voice 'alloy' (native voice is 'default'), and the chat model was a bare GGUF name (the chat route serves .nexus/.nxm). Both fixed in the script; no route change.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a8cfb94003ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/answer.wav`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_221933Z_runtime-voice-cascade_a8cfb94`
