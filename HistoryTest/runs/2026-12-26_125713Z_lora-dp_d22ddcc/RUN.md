# 2026-12-26_125713Z_lora-dp_d22ddcc — Spread of the private-training test: 300 learning runs and 300 noise-only runs

- **Date (UTC) / duration:** 2026-12-26T12:57:13Z / 467.8 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** d22ddcc52384bddf2900e54679fe6b91b5abecb6 / not recorded
- **Area / components under test:** lora-dp (bench test)
- **Machine:** cloud container

## What was tested and why

How far the loss falls in dp_training_learns_and_signs_its_epsilon when the noise is random, and how far without any example. The limit LEARNED = 0.5 in tests/lora_dp.rs is chosen from it, because the old limit 0.8 failed by chance in CI.

## How it was run

32 rows, expected batch 16, 30 steps, rank 4, learning rate 0.02, noise multiplier 0.8, clip 1.0, synthetic model, release build, four runs at a time.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 467.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d22ddcc52384` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_125713Z_lora-dp_d22ddcc`
