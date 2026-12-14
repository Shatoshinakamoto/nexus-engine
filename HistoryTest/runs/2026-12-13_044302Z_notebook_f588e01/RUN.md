# 2026-12-13_044302Z_notebook_f588e01 — NTI-107 notebook: unit, route, endpoint and UI tests

- **Date (UTC) / duration:** 2026-12-13T04:43:02Z / 53.7 s
- **Requested by / task or thread:** NTI-107 (thread Finish document and catdb follow-ups)
- **Commit / branch / PR:** f588e018d441573b614c3337e3501807219a8485 / not recorded
- **Area / components under test:** notebook (unit test)
- **Machine:** cloud container

## What was tested and why

Notebook view: catdb notebook unit tests, runtime catdb route test with a fake loopback chat (unpicked source never reaches the model, system citations, passage opens, overview picks), desktop endpoint allow-lists and parity, claude-ui catdb test and type check.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 53.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/nti107/tests.sh (script kept in artifacts)

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/smoke-summary.txt`: other evidence
- `artifacts/tests.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_044302Z_notebook_f588e01`
