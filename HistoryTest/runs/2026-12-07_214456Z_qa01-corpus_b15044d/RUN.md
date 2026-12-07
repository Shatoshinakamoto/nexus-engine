# 2026-12-07_214456Z_qa01-corpus_b15044d — UNX-QA-01 corpus check with per-file digests filled

- **Date (UTC) / duration:** 2026-12-07T21:44:56Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b15044d98b9527add108c3c2a4bbb88d2c149574 / not recorded
- **Area / components under test:** qa01-corpus (unit test)
- **Machine:** cloud container

## What was tested and why

verify-qa01-corpus.py after fill-qa01-digests.py filled 57/57 sha256

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b15044d98b95` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_214456Z_qa01-corpus_b15044d`
