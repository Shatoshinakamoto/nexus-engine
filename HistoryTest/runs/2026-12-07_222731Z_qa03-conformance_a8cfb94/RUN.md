# 2026-12-07_222731Z_qa03-conformance_a8cfb94 — UNX-QA-03 conformance suites with real models (live reasoning/code/FIM checks added)

- **Date (UTC) / duration:** 2026-12-07T22:27:31Z / 2.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a8cfb94003acba6efe31428941ca37a6649d4a72 (plus uncommitted changes) / not recorded
- **Area / components under test:** qa03-conformance (integration test)
- **Machine:** cloud container

## What was tested and why

scripts/conformance-suite.py against a release nexus-runtime with Qwen2.5-0.5B-Instruct Q8_0 and all-MiniLM-L6-v2 F16

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 2.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `a8cfb94003ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_222731Z_qa03-conformance_a8cfb94`
