# 2026-12-08_054200Z_unx-run17-video_44d34dc — UNX-RUN-17 video frames into a native vision model (SmolVLM)

- **Date (UTC) / duration:** 2026-12-08T05:42:00Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 44d34dc3774f69a5d61a4b73080042c1023c8109 / not recorded
- **Area / components under test:** unx-run17-video (e2e test)
- **Machine:** cloud container

## What was tested and why

input_video chat part: animated GIF and Motion-JPEG AVI decoded natively, frames sampled with the av.rs policy and seen by SmolVLM-256M-Instruct's native vision encoder; refusals.

## How it was run

cargo test -p nexus-runtime --lib video_frames; python3 -I tests/real/production/live_video_frames.py --bin target/release/nexus-runtime --models-dir <tmp> --vlm SmolVLM-256M-Instruct-Q8_0 --text-model qwen-0.5b --media <tmp> (clips made with ffmpeg from a 512x512 lighthouse photo zoomed per frame, and red 2 s + blue 2 s; release build of this commit's code; cloud 4 vCPU).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

unit 3/3; live 11/11: lighthouse GIF -> 'Lighthouse.', lighthouse AVI -> 'An animated lighthouse in front of a beautiful ocean.', red/blue GIF -> 'red, blue, and green' (green is a hallucination; red and blue present). Sampling: 4 frames at 0/1/2/3 s of 12 (GIF and AVI), 0/1.33/2.67/4 s of 16. Refusals mp4, fps+frames, label mov, 3 parts, broken GIF, text-only model.

passed 14, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

A vision model answers about a short video through frame sampling; every refusal named.

## How to reproduce

see command; clips: ffmpeg -loop 1 -i photo.jpg -t 3 -r 4 -vf scale=256:-2,zoompan=... out.gif / -c:v mjpeg out.avi

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/all.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_054200Z_unx-run17-video_44d34dc`
