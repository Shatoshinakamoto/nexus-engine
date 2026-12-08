# 2026-12-08_031123Z_qa03-conformance_321979b — UNX-QA-03 conformance: structured output on OpenAI and Ollama dialects

- **Date (UTC) / duration:** 2026-12-08T03:11:23Z / 50.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 321979b18fd63623b688b8ca606a953a4019f8ad / not recorded
- **Area / components under test:** qa03-conformance (integration test)
- **Machine:** cloud container

## What was tested and why

All 15 suites live; structured-output checks response_format json_schema, Ollama format schema and the named refusal of pattern. Models as in 2026-12-08_011143Z.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 50.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `321979b18fd6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_031123Z_qa03-conformance_321979b`
