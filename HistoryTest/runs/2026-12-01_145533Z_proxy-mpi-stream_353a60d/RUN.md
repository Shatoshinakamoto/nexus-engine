# 2026-12-01_145533Z_proxy-mpi-stream_353a60d — nexus-proxy library tests after the injectable-stream timeout fix

- **Date (UTC) / duration:** 2026-12-01T14:55:33Z / 7.4 s
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** 353a60d245af8ad1e51ec12646f39bc44faf7b02 / not recorded
- **Area / components under test:** proxy-mpi-stream (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-proxy library tests, including the new inject_stream_outlives_the_whole_request_upstream_timeout regression test (fails before the fix with 'upstream stream failed').

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 60, failed 0, skipped 0 (tests); exit code 0; duration 7.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `353a60d245af` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_145533Z_proxy-mpi-stream_353a60d`
