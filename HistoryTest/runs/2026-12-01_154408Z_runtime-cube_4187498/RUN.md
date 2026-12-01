# 2026-12-01_154408Z_runtime-cube_4187498 — nexus-runtime full suite with RCR-14 KV telemetry

- **Date (UTC) / duration:** 2026-12-01T15:44:08Z / 448.2 s
- **Requested by / task or thread:** RCR-14 benchmarks
- **Commit / branch / PR:** 418749881ad2f116f83d36c357e0cb3cf1411ead / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite after adding scheduler KV telemetry and the serve_bench example, on the tree merged with main.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1097, failed 0, skipped 7 (tests); exit code 0; duration 448.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `418749881ad2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_154408Z_runtime-cube_4187498`
