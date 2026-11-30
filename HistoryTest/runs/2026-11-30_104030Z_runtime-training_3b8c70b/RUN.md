# 2026-11-30_104030Z_runtime-training_3b8c70b — NRT-10 real run: BF16 adapter export on Qwen 2.5 0.5B

- **Date (UTC) / duration:** 2026-11-30T10:40:30Z / 166.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3b8c70b713f4822af5d2db44a08424d4c5165f7f / not recorded
- **Area / components under test:** runtime-training (e2e test)
- **Machine:** cloud container

## What was tested and why

train-lora with the new BF16 default export teaches a made-up fact; the BF16 .nxu verifies, loads with run --adapter and answers held-out questions while keeping unrelated knowledge

## How it was run

python3 -I tests/real/runtime/test_lora_real.py with NEXUS_TRAIN_MODEL set to the 0.5B model

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 1 (tests); exit code 0; duration 166.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3b8c70b713f4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_104030Z_runtime-training_3b8c70b`
