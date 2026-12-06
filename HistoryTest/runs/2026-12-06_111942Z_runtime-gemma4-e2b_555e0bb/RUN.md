# 2026-12-06_111942Z_runtime-gemma4-e2b_555e0bb — Gemma 4 E2B after merging the grouped q/k/v latency change

- **Date (UTC) / duration:** 2026-12-06T11:19:42Z / 11.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 555e0bbda8d4ef0d0712a84c17e73f6bab2625be (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-gemma4-e2b (integration test)
- **Machine:** cloud container

## What was tested and why

Re-check of the real E2B (pinned 2a8538c2, Q4_0) against the float64 reference after the merge with LAT-8 grouped q/k/v projections, which touched the attention code that KV-shared layers use. F16 transcode, bound 1e-3, same argmax at every position, Paris completion and chat answer.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 11.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `555e0bbda8d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_111942Z_runtime-gemma4-e2b_555e0bb`
