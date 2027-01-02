# 2026-12-26_192807Z_claude-rust_0d67d60 — NEXUS Desktop CI job, after a fix

- **Date (UTC) / duration:** 2026-12-26T19:28:07Z / 135.9 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 0d67d6055ae381342f39392a35be34add29585cc / not recorded
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

Type check, words, contrast, shell tests, core tests with parity; the first run did not compile a test helper

## How it was run

the steps of the ci.yml job

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 51, failed 0, skipped 0 (tests); exit code 101; duration 135.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `0d67d6055ae3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_192807Z_claude-rust_0d67d60`
