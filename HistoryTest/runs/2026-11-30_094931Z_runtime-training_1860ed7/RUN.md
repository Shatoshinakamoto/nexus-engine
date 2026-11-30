# 2026-11-30_094931Z_runtime-training_1860ed7 — NRT-10 slice-swept LoRA training of Qwen 2.5 7B on a 15 GB machine under a 6 GB heap budget

- **Date (UTC) / duration:** 2026-11-30T09:49:31Z / 1657.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1860ed72f41965248e76fb7c960e6c2b40beee11 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-training (e2e test)
- **Machine:** cloud container

## What was tested and why

Qwen 2.5 7B q8_0 (.nexus from Ollama qwen2.5:7b) needs about 29 GB as resident f32 weights, twice this machine's RAM. train-lora with --max-resident-mb 6000 must sweep (one layer + LM head at a time), stay under the budget, learn the made-up fact, answer held-out questions natively with run --adapter, keep unrelated knowledge (fixed replay rows), refuse tampered and wrong-base updates

## How it was run

python3 -I tests/real/runtime/test_lora_real.py with NEXUS_TRAIN_MODEL=qwen2.5-7b.nexus NEXUS_TRAIN_MAX_RESIDENT_MB=6000 NEXUS_TRAIN_REPLAY_SOURCE=fixed NEXUS_TRAIN_STEPS=10 NEXUS_TRAIN_BATCH=4

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 1657.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1860ed72f419` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_094931Z_runtime-training_1860ed7`
