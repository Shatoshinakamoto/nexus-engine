# 2026-12-02_004844Z_runtime-cube_e087356 — nexus-runtime full suite after serve --max-sessions (RCR-13 part 2)

- **Date (UTC) / duration:** 2026-12-02T00:48:44Z / 348.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e08735600b40e0de0011af93cd7efb532036c694 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite including tests/cube_sessions_flag.rs (range guard, set-once, flag enables batching).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1115, failed 0, skipped 7 (tests); exit code 0; duration 348.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e08735600b40` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_004844Z_runtime-cube_e087356`
