# 2027-01-02_122158Z_merge-main-nti153_3f69f07 — Newest main merged into the NTI-153 branch (2027-01-02)

- **Date (UTC) / duration:** 2027-01-02T12:21:58Z / not recorded
- **Requested by / task or thread:** NTI-153
- **Commit / branch / PR:** 3f69f07cde9e6f2c6cfb216f960c0235c9923a79 / not recorded
- **Area / components under test:** merge-main-nti153 (unit test)
- **Machine:** cloud container

## What was tested and why

Checks of pull request 587 after main was taken as it is and the NTI-153 changes re-applied.

## How it was run

Debug build on 4 cloud cores.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Runtime library, privacy and network audit tests 2032 passed, 10 ignored; clippy, fmt, lock file, Python tests and documentation checks passed. The end-to-end tiers and the gate on a model were not run here.

passed 2032, failed 0, skipped 10.

## Failures and analysis

none

## Verdict: pass

All checks run here pass.

## How to reproduce

Check out commit `3f69f07cde9e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clippy5.log`: log of the run
- `logs/fm5.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122158Z_merge-main-nti153_3f69f07`
