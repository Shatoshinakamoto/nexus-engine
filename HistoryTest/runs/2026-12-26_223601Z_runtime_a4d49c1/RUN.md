# 2026-12-26_223601Z_runtime_a4d49c1 — CAP-415/437 context folding, switch off against on, Qwen2.5-0.5B

- **Date (UTC) / duration:** 2026-12-26T22:36:01Z / 771.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a4d49c1553d6f68af7add0a19b4908b72e533025 / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Whether NEXUS_CONTEXT_FOLD_WORDS=1500 answers over-long requests, and what it costs on requests that fit

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The log holds the numbers per case set.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 771.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a4d49c1553d6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_223601Z_runtime_a4d49c1`
