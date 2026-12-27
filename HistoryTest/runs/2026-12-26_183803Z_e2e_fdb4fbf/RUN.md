# 2026-12-26_183803Z_e2e_fdb4fbf — Rest of the js job and the four end-to-end tiers, after the roadmap link and the contract test were repaired

- **Date (UTC) / duration:** 2026-12-26T18:38:03Z / 50.9 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** fdb4fbfc1933cdbfd80f9807997504fce15a8e8e / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

The first run of the same day stopped at master-roadmap-check.py, because docs/features/develop-teams.md was not linked. It also showed that the six workflow contract tests never ran. This run repeats that test file and goes on from the step that failed.

## How it was run

Release programs built from main of the same day; Python environment from research/weight-compiler/requirements.txt; one scratch folder per tier.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 121, failed 0, skipped 0 (tests); exit code 0; duration 50.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fdb4fbfc1933` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183803Z_e2e_fdb4fbf`
