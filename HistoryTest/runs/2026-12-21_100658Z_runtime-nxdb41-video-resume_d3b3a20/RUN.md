# 2026-12-21_100658Z_runtime-nxdb41-video-resume_d3b3a20 — PC-NXDB-41-2/41-3 cloud: SD 2.1 video from NXDB partitions + latent-cache resume

- **Date (UTC) / duration:** 2026-12-21T10:06:58Z / 1362.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d3b3a2082dd039234258a56a292254962acfe95d (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-nxdb41-video-resume (integration test)
- **Machine:** cloud container

## What was tested and why

41-2: Text2Video-Zero video (4 frames 256x256, 12 steps) from NXDB partitions vs safetensors, byte compare. 41-3: 512x512 DDIM 20 steps with latents cached in an NXDB GenCache every 5 steps, then resumed from step 15 after reopening; pixels compared, times printed

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 1362.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d3b3a2082dd0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_100658Z_runtime-nxdb41-video-resume_d3b3a20`
