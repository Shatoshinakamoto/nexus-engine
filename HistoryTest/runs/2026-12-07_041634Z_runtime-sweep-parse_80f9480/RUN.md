# 2026-12-07_041634Z_runtime-sweep-parse_80f9480 — sweep_exec unit tests after the reasoning-marker parse fix

- **Date (UTC) / duration:** 2026-12-07T04:16:34Z / 0.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 80f9480d0538c3cde388526b835ebe274e69edfa / not recorded
- **Area / components under test:** runtime-sweep-parse (unit test)
- **Machine:** cloud container

## What was tested and why

sweep_exec unit tests incl. new parser_reads_the_reply_after_a_reasoning_marker (Gemma 4 E2B '<channel|>ANSWER:' replies)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `80f9480d0538` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_041634Z_runtime-sweep-parse_80f9480`
