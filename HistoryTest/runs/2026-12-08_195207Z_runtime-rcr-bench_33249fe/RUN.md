# 2026-12-08_195207Z_runtime-rcr-bench_33249fe — RCR-11 shared U-Net pass and RCR-12 batched Whisper (serial rerun)

- **Date (UTC) / duration:** 2026-12-08T19:52:07Z / 221.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 33249fe9e70fbeaab277aed758d0d248a3737eed (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-rcr-bench (bench test)
- **Machine:** cloud container

## What was tested and why

Same as the invalid run before it, one test at a time: SD 2.1 base batch-4 U-Net vs two batch-2 passes at 512 px; Whisper tiny encoder + 24 decoder steps for 4 windows batched vs separate

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 221.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `33249fe9e70f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_195207Z_runtime-rcr-bench_33249fe`
