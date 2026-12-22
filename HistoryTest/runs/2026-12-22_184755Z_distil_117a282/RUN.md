# 2026-12-22_184755Z_distil_117a282 — LTS-2: gate of the data hand-over with the real program and the GSM8K training rows

- **Date (UTC) / duration:** 2026-12-22T18:47:55Z / 4.5 s
- **Requested by / task or thread:** distillation thread
- **Commit / branch / PR:** 117a28271930494415bee5f29afd9d8fad550caf / not recorded
- **Area / components under test:** distil (e2e test)
- **Machine:** cloud container

## What was tested and why

A requester seals the training data of a signed LoRA job for one provider, the provider opens and wipes it; then the package and the rules are attacked.

## How it was run

Release build of nexus-distil; data: train.jsonl of dst_rows_gsm8k.py --heldout 1100 --train 3000 (SHA-256 025a6203...b4f419); plus 256 MiB of random bytes for the timing.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `117a28271930` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_184755Z_distil_117a282`
