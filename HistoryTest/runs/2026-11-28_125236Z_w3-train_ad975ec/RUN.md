# 2026-11-28_125236Z_w3-train_ad975ec — RR-W3-300 tiny CPU training study (UNX-RSH-09) golden reproduction and unit tests

- **Date (UTC) / duration:** 2026-11-28T12:52:36Z / 83.0 s
- **Requested by / task or thread:** w3-merge-quantize-train
- **Commit / branch / PR:** ad975ec377edba11685405e4162651034313d928 / claude/project-thread-evso16
- **Area / components under test:** w3-train (eval test)
- **Machine:** cloud container

## What was tested and why

Train the 2,410-parameter digits MLP on CPU, quantize ternary, reproduce golden values; run the study's 12 unit tests.

## How it was run

research/weight-compiler: qat_ternary_study.py --self-check; python3 -m unittest test_qat_ternary_study (scikit-learn 1.9.1 needed, previously undeclared)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0; exit code 0; duration 83.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ad975ec377ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_125236Z_w3-train_ad975ec`
