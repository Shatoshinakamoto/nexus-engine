# 2026-12-22_135825Z_ci_98a8f3e — CI triggers and cancel rule: 12 checks and the roadmap census

- **Date (UTC) / duration:** 2026-12-22T13:58:25Z / 7.7 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 98a8f3ea92e6878fc25f80ea0a92ea7c507a1aad / claude/ci-push-main-only-17979478457756
- **Area / components under test:** ci (unit test)
- **Machine:** cloud container

## What was tested and why

That a push starts a CI run on main only, that pull requests into main and the start by hand stay, that no other event starts a run, and the cancel rule and time limits from PR 535.

## How it was run

Python standard library only; the workflow file is read as text.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0; exit code 0; duration 7.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `98a8f3ea92e6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_135825Z_ci_98a8f3e`
