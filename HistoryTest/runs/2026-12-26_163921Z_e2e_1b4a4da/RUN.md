# 2026-12-26_163921Z_e2e_1b4a4da — JavaScript job and four end-to-end tiers of the GitHub workflow, run locally before the site pull request

- **Date (UTC) / duration:** 2026-12-26T16:39:21Z / 79.6 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 1b4a4da53d53365410d976f435f896dff1488f11 / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

The steps of .github/workflows/ci.yml that a change of the site, the example programs and the documents can touch: the js job and the four tiers of tests/e2e. The program code is that of main; the pull request changes none of it.

## How it was run

Release programs built from main of the same day; Python environment from research/weight-compiler/requirements.txt; one scratch folder per tier.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 79.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1b4a4da53d53` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_163921Z_e2e_1b4a4da`
