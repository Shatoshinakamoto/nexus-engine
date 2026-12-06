# 2026-12-06_100819Z_runtime-q4h_328ba89 — Q4_0H: kernels, ollama, runtime test suites

- **Date (UTC) / duration:** 2026-12-06T10:08:19Z / 249.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 328ba89598d4df97d497f6c8a9b31b2cb4b71aa6 / not recorded
- **Area / components under test:** runtime-q4h (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-ternary-kernels, nexus-ollama and nexus-runtime tests after adding the Q4_0H dtype

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 249.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `328ba89598d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_100819Z_runtime-q4h_328ba89`
