# 2026-12-12_235722Z_notebook-study_237e760 — NTI-65 notebook: system-side citation attribution on the recorded model answers

- **Date (UTC) / duration:** 2026-12-12T23:57:22Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 237e760eba4aec9c49b1c70f9c11268d63ad2eb1 / not recorded
- **Area / components under test:** notebook-study (eval test)
- **Machine:** cloud container

## What was tested and why

No model: re-scores the answers of run 2026-12-12_233654Z_notebook-study_ba9cbd4 with system-side attribution (a sentence is kept and cited only if one shown passage holds all its exact spans and >=60% of its non-question words). Threshold chosen on this same data (in sample).

## How it was run

scripts/research/nti65_notebook_study.py attribute

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (packages); exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `237e760eba4a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/nti65_run1_input.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nti65_attr2.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_235722Z_notebook-study_237e760`
