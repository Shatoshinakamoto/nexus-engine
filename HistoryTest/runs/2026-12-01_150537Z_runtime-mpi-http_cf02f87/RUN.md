# 2026-12-01_150537Z_runtime-mpi-http_cf02f87 — mpi_inject_http after the stable picture-refusal test

- **Date (UTC) / duration:** 2026-12-01T15:05:37Z / 150.4 s
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** cf02f87dd348ac1c3bd81188b999b1c0b6f73af7 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mpi-http (integration test)
- **Machine:** cloud container

## What was tested and why

All mpi_inject_http tests, after giving inject_route_refuses_pictures_it_cannot_use a 4096-token stream so it cannot end before the refusals are checked (it failed once under load in the OGEC thread's full run).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 150.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cf02f87dd348` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_150537Z_runtime-mpi-http_cf02f87`
