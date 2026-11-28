# 2026-11-28_143230Z_w1-runtime-tools_7bf0152 — RR-W1 tool calls with real Qwen2.5-0.5B over HTTP

- **Date (UTC) / duration:** 2026-11-28T14:32:30Z / 43.3 s
- **Requested by / task or thread:** W1-runtime-real-run
- **Commit / branch / PR:** 7bf0152d1a358249e8c4e90c4936de36103f401f / claude/project-thread-vkwi0g
- **Area / components under test:** w1-runtime-tools (e2e test)
- **Machine:** cloud container

## What was tested and why

Declared tool is called by name with city=Paris; tool_choice none returns text.

## How it was run

nexus-runtime serve with Q8_0 compile of the real model.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 43.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_tools_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_143230Z_w1-runtime-tools_7bf0152`
