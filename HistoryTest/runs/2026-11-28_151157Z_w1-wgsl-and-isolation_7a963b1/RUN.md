# 2026-11-28_151157Z_w1-wgsl-and-isolation_7a963b1 — w1-wgsl-and-isolation

- **Date (UTC) / duration:** 2026-11-28T15:11:57Z / 73.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 7a963b1 / not recorded
- **Area / components under test:** w1-wgsl-and-isolation (unit test)
- **Machine:** cloud container

## What was tested and why

naga WGSL validation (no GPU), isolation fail-closed, supervisor, unmapped-tensor and tool-schema unit tests

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 589, failed 0, skipped 2 (tests); exit code 0; duration 73.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7a963b1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_151157Z_w1-wgsl-and-isolation_7a963b1`
