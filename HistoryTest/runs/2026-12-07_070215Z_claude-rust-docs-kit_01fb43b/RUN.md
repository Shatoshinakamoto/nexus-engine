# 2026-12-07_070215Z_claude-rust-docs-kit_01fb43b — docs_kit + docs_cli tests with the DOC-12 model-overview prompt

- **Date (UTC) / duration:** 2026-12-07T07:02:15Z / 0.7 s
- **Requested by / task or thread:** DOC-12
- **Commit / branch / PR:** 01fb43bcc53eaf7c6a4bff7237e204faf4ad541b (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust-docs-kit (unit test)
- **Machine:** cloud container

## What was tested and why

model_summary_prompt fences the summary as data, cleans lines, caps size; docs summary --model-prompt CLI

## How it was run

cargo test -p claude-rust-core --lib docs_

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070215Z_claude-rust-docs-kit_01fb43b`
