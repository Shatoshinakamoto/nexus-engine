# 2026-12-26_222413Z_runtime_714cff6 — CAP-434 environment line, switch off against on, Qwen2.5-0.5B

- **Date (UTC) / duration:** 2026-12-26T22:24:13Z / 38.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 714cff682c558eba300905bd512cf72116cddbc9 / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Whether NEXUS_ENV_CONTEXT=1 improves answers about the computer, and what it costs

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See logs. Computer questions 2/12 off, 10/12 on in the first run; unrelated 10/10 off, 9/10 on. Read the log of this run for its own numbers.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 38.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `714cff682c55` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_222413Z_runtime_714cff6`
