# 2026-12-08_030351Z_qa03-conformance_f316bce — UNX-QA-03 conformance with real structured output

- **Date (UTC) / duration:** 2026-12-08T03:03:51Z / 149.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f316bce66fc89167e68044613da6e4a226faf47e / not recorded
- **Area / components under test:** qa03-conformance (integration test)
- **Machine:** cloud container

## What was tested and why

All 15 suites live; structured-output now checks a json_schema answer that parses and matches the schema, plus a named refusal for an unsupported keyword (pattern). Models as in 2026-12-08_011143Z.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 149.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f316bce66fc8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_030351Z_qa03-conformance_f316bce`
