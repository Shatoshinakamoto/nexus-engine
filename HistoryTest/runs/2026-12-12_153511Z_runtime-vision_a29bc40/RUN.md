# 2026-12-12_153511Z_runtime-vision_a29bc40 — PRC-13/18 regressions: nexus-ollama lib, runtime tokenizer/vision/mid_prompt unit tests, vision_native

- **Date (UTC) / duration:** 2026-12-12T15:35:11Z / 1.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a29bc401c3a6fb26f117828c77ef0ac52617e194 / not recorded
- **Area / components under test:** runtime-vision (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests touched by pan-and-scan (crop rule vs reference boxes), the Gemma picture prompt change and the Qwen2.5-VL projector allow-list.

## How it was run

cargo test --release

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 258, failed 0, skipped 0 (tests); exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a29bc401c3a6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_153511Z_runtime-vision_a29bc40`
