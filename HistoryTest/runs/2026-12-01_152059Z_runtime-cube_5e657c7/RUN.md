# 2026-12-01_152059Z_runtime-cube_5e657c7 — Undo, injection and lib tests after merging main again

- **Date (UTC) / duration:** 2026-12-01T15:20:59Z / 273.9 s
- **Requested by / task or thread:** RCR-6 undo follow-up
- **Commit / branch / PR:** 5e657c729fd0b5331ae0eeef31f7b3d27f152394 / 433
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Targeted re-run after main brought server.rs/tokenizer.rs changes: lib unit tests plus cube_undo, cube_inject, cube_inject_http, mpi_inject_http.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 858, failed 0, skipped 4 (tests); exit code 0; duration 273.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5e657c729fd0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_152059Z_runtime-cube_5e657c7`
