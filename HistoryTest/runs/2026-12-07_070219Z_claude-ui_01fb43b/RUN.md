# 2026-12-07_070219Z_claude-ui_01fb43b — claude-ui unit tests + type check with the Docs model-overview button

- **Date (UTC) / duration:** 2026-12-07T07:02:19Z / 15.2 s
- **Requested by / task or thread:** DOC-12
- **Commit / branch / PR:** 01fb43bcc53eaf7c6a4bff7237e204faf4ad541b (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

UI suite after DocsView.modelPrompt and the DevelopDocs button

## How it was run

npx tsc --noEmit -p . && npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 326, failed 0, skipped 0 (tests); exit code 0; duration 15.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `01fb43bcc53e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070219Z_claude-ui_01fb43b`
