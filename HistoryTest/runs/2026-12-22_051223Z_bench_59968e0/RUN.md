# 2026-12-22_051223Z_bench_59968e0 — NBS-21 model-card model-index import gate (live Hugging Face cards)

- **Date (UTC) / duration:** 2026-12-22T05:12:23Z / 231.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 59968e0231282678fa8706ecad240eaab3a4ccd7 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Fetch most-downloaded eval-results and model-index repos with cardData, import, verify all, >= 10 LibriSpeech WER records from model-index with fractions in (0, 0.5], whisper-small clean < other

## How it was run

bash scripts/real/nbs_model_index_real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 231.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `59968e023128` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_051223Z_bench_59968e0`
