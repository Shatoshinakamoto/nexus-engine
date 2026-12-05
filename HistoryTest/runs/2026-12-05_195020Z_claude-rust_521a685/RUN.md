# 2026-12-05_195020Z_claude-rust_521a685 — claude-rust-core tests after the Claude-desktop Develop redesign (DEV-2)

- **Date (UTC) / duration:** 2026-12-05T19:50:20Z / 6.9 s
- **Requested by / task or thread:** Develop tab thread
- **Commit / branch / PR:** 521a6857b266c10c93139939d9029f797d3a29e5 / claude/project-thread-lyy4qa
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Board core incl. new project_knowledge_and_artifacts (person-only instructions/knowledge/archive, knowledge path rules, artifact formats, stars) plus the full app core and parity suites, on the merged main.

## How it was run

cargo test -p claude-rust-core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 200, failed 0, skipped 0 (tests); exit code 0; duration 6.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_195020Z_claude-rust_521a685`
