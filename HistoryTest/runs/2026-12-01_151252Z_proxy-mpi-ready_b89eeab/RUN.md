# 2026-12-01_151252Z_proxy-mpi-ready_b89eeab — nexus-proxy library tests after the native-ready wait

- **Date (UTC) / duration:** 2026-12-01T15:12:52Z / 6.7 s
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** b89eeab5b5e2f482704097ba1abf1b6da9a1da9f / not recorded
- **Area / components under test:** proxy-mpi-ready (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-proxy library tests, including inject_before_the_runtime_session_line_waits_and_is_relayed (409 before the fix).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 61, failed 0, skipped 0 (tests); exit code 0; duration 6.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b89eeab5b5e2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_151252Z_proxy-mpi-ready_b89eeab`
