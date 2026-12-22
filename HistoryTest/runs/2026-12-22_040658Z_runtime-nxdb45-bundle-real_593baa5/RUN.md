# 2026-12-22_040658Z_runtime-nxdb45-bundle-real_593baa5 — NXDB-45 real: one bundle store with qwen2, llama (SmolLM2) and granitehybrid answers like the separate stores

- **Date (UTC) / duration:** 2026-12-22T04:06:58Z / 654.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 593baa5a84850549c2adf92d77b245f88fc6d751 / not recorded
- **Area / components under test:** runtime-nxdb45-bundle-real (integration test)
- **Machine:** cloud container

## What was tested and why

Three real GGUFs imported to separate NXDB model folders and one bundle; logits at every position of 5 real prompts per family compared bit for bit; executors checked

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 101; duration 654.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `593baa5a8485` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_040658Z_runtime-nxdb45-bundle-real_593baa5`
