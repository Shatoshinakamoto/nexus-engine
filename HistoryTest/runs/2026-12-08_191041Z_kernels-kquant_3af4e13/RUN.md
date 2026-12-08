# 2026-12-08_191041Z_kernels-kquant_3af4e13 — kernels-kquant

- **Date (UTC) / duration:** 2026-12-08T19:10:41Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3af4e136fb7f74178717c53fb2ec5d73dec780e4 (plus uncommitted changes) / not recorded
- **Area / components under test:** kernels-kquant (unit test)
- **Machine:** cloud container

## What was tested and why

NFL-2 follow-up: native Q5_K matvec (portable + AVX2 same bits) vs dequantised f64 reference; Q5_K decoder vs a literal transcription of ggml's loop

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3af4e136fb7f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_191041Z_kernels-kquant_3af4e13`
