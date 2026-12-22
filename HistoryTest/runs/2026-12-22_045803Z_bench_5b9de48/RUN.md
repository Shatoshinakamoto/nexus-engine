# 2026-12-22_045803Z_bench_5b9de48 — NBS-24 model alias gate (real Epoch AI, LMArena, Hugging Face, DeepSeek card)

- **Date (UTC) / duration:** 2026-12-22T04:58:03Z / 123.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5b9de4802f6b47ea38822e480ae3a05b1a47a6b3 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Import Epoch AI (live), Hugging Face eval results (live, 150 repos), LMArena (2026-12-21 real download reused: datasets server answered 503 today), DeepSeek-R1 vendor card; score together; check joins >= 30, DeepSeek-R1 one model with three publishers, Llama 3 8B Instruct joined

## How it was run

env NBS_SRC_DIR=/tmp/nbs24src bash scripts/real/nbs_alias_real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 123.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5b9de4802f6b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_045803Z_bench_5b9de48`
