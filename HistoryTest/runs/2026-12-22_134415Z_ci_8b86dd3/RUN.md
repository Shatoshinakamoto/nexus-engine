# 2026-12-22_134415Z_ci_8b86dd3 — CI cancel rule for main: 9 checks and the roadmap census

- **Date (UTC) / duration:** 2026-12-22T13:44:15Z / 8.2 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 8b86dd33dd49b32b400f3820723eaa02cca0f8a6 / claude/ci-main-no-cancel-179794657827720
- **Area / components under test:** ci (unit test)
- **Machine:** cloud container

## What was tested and why

That a newer push no longer cancels a running CI run on main, that branches and pull requests still cancel, and that every working job has a time limit. The census check shows the changed docs do not alter the roadmap inventory.

## How it was run

Python standard library only; the workflow file is read as text. The same rule test was run by hand against the old workflow file, where test_a_running_run_on_main_is_left_to_finish fails.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0; exit code 0; duration 8.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8b86dd33dd49` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_134415Z_ci_8b86dd3`
