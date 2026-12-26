# 2026-12-26_210743Z_media-tools-real_d7255f7 — Media tools with the real models

- **Date (UTC) / duration:** 2026-12-26T21:07:43Z / 64.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** d7255f776fe603b98b85ea8b9f86806909c869ad / claude/project-thread-teq3go
- **Area / components under test:** media-tools-real (integration test)
- **Machine:** cloud container

## What was tested and why

Edit by text, speak, dub, cut-out, erase, enlarge and a spoken consent through the HTTP routes; word times and both picture networks against a reference program

## How it was run

release build, whisper-tiny, vits-ljs, distilbert-nsfw-text, vit-nsfw-image, realesr-general-x4v3, isnet-general-use; public JFK clip; one public test picture 480x343 (not stored here)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 64.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d7255f776fe6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_210743Z_media-tools-real_d7255f7`
