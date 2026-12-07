# 2026-12-07_213528Z_runtime-ogec_dc818f6 — OGEC-9b video loop with the numpy clip backend (no ffmpeg): banded vs tiny decode, trail score

- **Date (UTC) / duration:** 2026-12-07T21:35:28Z / 1.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dc818f6dcbe9ec394da8eae9d7004c24a439ce0e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Same-backend cloud reference for the PC pass (no ffmpeg there): action clip 16 frames 512 px, loop mode, banded and NEXUS_SD_DECODE=tiny, trail score vs a painting of the background

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dc818f6dcbe9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/np16.sh`: test project as it was given to the test
- `results/np16res/banded_action_loop.jsonl`: result file
- `results/np16res/banded_summary.json`: result file
- `results/np16res/tiny_action_loop.jsonl`: result file
- `results/np16res/tiny_summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_213528Z_runtime-ogec_dc818f6`
