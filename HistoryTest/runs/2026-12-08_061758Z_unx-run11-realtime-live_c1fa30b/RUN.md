# 2026-12-08_061758Z_unx-run11-realtime-live_c1fa30b — UNX-RUN-11 realtime voice channel live (WebSocket, Whisper-tiny + Qwen2.5 0.5B + VITS)

- **Date (UTC) / duration:** 2026-12-08T06:17:58Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** c1fa30b84630b5a860b3ad27339b18a350fe975f / not recorded
- **Area / components under test:** unx-run11-realtime-live (e2e test)
- **Machine:** cloud container

## What was tested and why

The realtime voice channel GET /v1/nexus/realtime/ws carries speech both ways with native models: server VAD turns, Whisper transcript, chat answer, VITS speech streamed while the model writes, barge-in cancel with flush inside 50 ms, wall-clock delays, refusals, channel cap.

## How it was run

python3 -I tests/real/production/live_realtime_voice.py --bin target/release/nexus-runtime --models-dir <tmp>/models --model qwen-0.5b --librispeech <data>/libri (models folder: qwen-0.5b.nexus, whisper-tiny, vits-ljs, safety classifiers; question clips from the runtime's own voice plus LibriSpeech 1089-134686-0000 as human barge-in speech; stdlib WebSocket client; release binary built from this commit's sources - the only later edit is a unit-test literal)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

18/18 checks pass. Turn 1: transcript 'What is the capital of France?' (ASR 1626 ms), answer 'The capital of France is Paris.', first audio 2459 ms after the turn end, done 3430 ms; spoken answer transcribed back identically (word overlap 1.0), output stored with provenance mark. Barge-in by human speech: answer cancelled, flush 1 ms (budget 50), 0 audio frames after the cancel (2 queued frames dropped), engines stopped 847 ms later; next answer roundtrip 2511 ms. Client cancel flush 0 ms. create_response=false waits for response.create. Named errors for unknown event, bad base64, odd PCM, bad VAD setting, unknown key, cancel with nothing live. 8 channels open, 9th refused 429, slot freed on close. No token -> 401, bad model -> 400 before upgrade.

passed 18, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

all checks pass with real models

## How to reproduce

Fetch whisper-tiny, vits-ljs, distilbert-nsfw-text, vit-nsfw-image with scripts/real/fetch_models.py, put a Qwen2.5 0.5B .nexus as qwen-0.5b.nexus, build release, run the command above.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rt_run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/rt_summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_061758Z_unx-run11-realtime-live_c1fa30b`
