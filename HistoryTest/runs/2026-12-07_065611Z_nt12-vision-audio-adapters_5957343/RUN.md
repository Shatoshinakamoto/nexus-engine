# 2026-12-07_065611Z_nt12-vision-audio-adapters_5957343 — NT-12 research: LoRA adapters on vision (SmolVLM 256M) and audio (Voxtral Mini 3B) models

- **Date (UTC) / duration:** 2026-12-07T06:56:11Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5957343561bb721ef5b2134b29f16f97ce570a16 / main
- **Area / components under test:** nt12-vision-audio-adapters (eval test)
- **Machine:** cloud container

## What was tested and why

train-lora on the text decoder of a VLM and an audio LLM, then run with a picture / speech clip with and without the adapter

## How it was run

nexus-runtime train-lora + run --image/--audio --adapter (release build, plus the uncommitted auto-mode and key-folder fixes for the last check)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Both adapters answer the trained fact with a picture/clip attached and keep the picture/clip answer; auto mode now picks swept for Voxtral on 15 GB

passed 3, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Roadmap NT-12 vision/audio adapters item

## How to reproduce

Check out commit `5957343561bb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lab.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065611Z_nt12-vision-audio-adapters_5957343`
