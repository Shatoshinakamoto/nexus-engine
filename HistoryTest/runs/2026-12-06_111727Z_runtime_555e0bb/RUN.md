# 2026-12-06_111727Z_runtime_555e0bb — Regression after native Gemma 4 (no-fail-fast)

- **Date (UTC) / duration:** 2026-12-06T11:17:27Z / 105.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 555e0bbda8d4ef0d0712a84c17e73f6bab2625be (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Same suites as 2026-12-06_111141Z with --no-fail-fast, so every test binary runs. Expected environment failures: server convert-job tests under the 16 GiB write floor (box has under 6 GiB free) and the known pre-existing fourth-mode API, desktop_tasks_server hard-link and direct_load symlink-as-root tests.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1425, failed 14, skipped 8 (tests); exit code 101; duration 105.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `555e0bbda8d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_111727Z_runtime_555e0bb`
