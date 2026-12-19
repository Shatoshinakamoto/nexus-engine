# 2026-12-19_125736Z_runtime-mirage_d06461b — Mirage final cloud re-check on main d06461b5 before resolving

- **Date (UTC) / duration:** 2026-12-19T12:57:36Z / 0.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d06461b538bb61ffaedeadf24a0336ef2d64b9d9 / not recorded
- **Area / components under test:** runtime-mirage (unit test)
- **Machine:** cloud container

## What was tested and why

Mirage + elastic unit tests, clippy on Mirage files, release build, verify-cact, native vs official comparison on 3 pictures, .nxm vs folder identity

## How it was run

cargo test -p nexus-runtime --lib -- vision_mirage neuro_elastic; nexus-mirage verify-cact; scripts/research/mirage/run_compare.sh with the 2026-12-12 official captures

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

30 unit tests pass (1 ignored). verify-cact match 0.999945. synth1 6/6 match; gray 2/3 (known S score DIFF); COCO 5/9 (known MRG-6 gap, left to PC-MRG-4). .nxm run identical to folder run after the script fix. Official engine not run in the cloud (PC only by rule).

passed 30, failed 0, skipped 1 (tests); exit code 0; duration 0.9 s.

## Failures and analysis

Known: COCO pole box and grey S string (same as 2026-12-12 run 130531Z). run_compare.sh exits 1 because of those known gaps.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d06461b538bb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/run_compare.log`: log of the run
- `logs/verify.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/compare_coco_231049.jpg.json`: result file
- `results/compare_gray.png.json`: result file
- `results/compare_synth1.png.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_125736Z_runtime-mirage_d06461b`
