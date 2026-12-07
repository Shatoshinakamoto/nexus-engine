# 2026-12-07_034710Z_runtime-latency_52d55d2 — LAT-9 MLA heads on the pool: runtime lib + MLA/MoE batch + slices suites

- **Date (UTC) / duration:** 2026-12-07T03:47:10Z / 208.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 52d55d227b230a12ef35c07d2d56b14b8a0ef51f (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-latency (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 969, failed 0, skipped 4 (tests); exit code 0; duration 208.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `52d55d227b23` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_034710Z_runtime-latency_52d55d2`
