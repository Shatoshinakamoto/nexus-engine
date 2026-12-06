# 2026-12-06_203642Z_runtime-latency_32cba3b — LAT-11 prefill attention all items: runtime lib + batched suites

- **Date (UTC) / duration:** 2026-12-06T20:36:42Z / 255.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 32cba3b1c7d40257656869d0beefdfd934a78a6d (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-latency (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1032, failed 0, skipped 8 (tests); exit code 0; duration 255.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `32cba3b1c7d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_203642Z_runtime-latency_32cba3b`
