# 2026-12-06_064725Z_arena-idea-lab_bc4458e — Arena ideas lab: 10 small experiments on real Qwen2.5-0.5B activations

- **Date (UTC) / duration:** 2026-12-06T06:47:25Z / 234.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bc4458e6ccbe9445e251978ae5a1308350bb4dbb / not recorded
- **Area / components under test:** arena-idea-lab (eval test)
- **Machine:** cloud container

## What was tested and why

Tests the not-yet-concrete arena ideas (NX-17/18/19/08/04/12/13, EXP-M3/M4/M6/N2/E4, R2/R4/R6) on real weights and real text

## How it was run

numpy reference forward of Qwen2.5-0.5B-Instruct (sanity: 'The capital of France is' -> Paris), 1024 tokens each of: unseen technical prose (first 6000 bytes of docs/features/serving-runtime.md), Python 3.12 json/decoder.py, GPL-2 text; teacher forced; seed 20261206; text SHA-256s in projects/input

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 234.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bc4458e6ccbe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/texts.sha256`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_064725Z_arena-idea-lab_bc4458e`
