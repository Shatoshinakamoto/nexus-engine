# 2026-12-26_183606Z_e2e_85fcc6b — JavaScript job and four end-to-end tiers of the GitHub workflow, run locally before the site pull request

- **Date (UTC) / duration:** 2026-12-26T18:36:06Z / 46.6 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 85fcc6bb89b6d1d6eb28cd95812c955812e34f3c / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

The steps of .github/workflows/ci.yml that a change of the site, the example programs and the documents can touch: the js job and the four tiers of tests/e2e. The program code is that of main; the pull request changes none of it.

## How it was run

Release programs built from main of the same day; Python environment from research/weight-compiler/requirements.txt; one scratch folder per tier.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 1; duration 46.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `85fcc6bb89b6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183606Z_e2e_85fcc6b`
