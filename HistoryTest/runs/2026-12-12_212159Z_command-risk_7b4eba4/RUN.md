# 2026-12-12_212159Z_command-risk_7b4eba4 — NTI-81 unit tests: claude-rust-core (whole crate) + claude-ui develop tests

- **Date (UTC) / duration:** 2026-12-12T21:21:59Z / 40.7 s
- **Requested by / task or thread:** NTI-81 thread: Plan native tools and integrations for NEXUS
- **Commit / branch / PR:** 7b4eba4f1f9d36cef0affb1c98efdd13c930b42a / not recorded
- **Area / components under test:** command-risk (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-rust-core test suite (command_risk tiers, develop bypass_refusal/program_refusal, agent_cli destructive RUN asks every time and catastrophic never runs, mcp_stdio, bridge Bypass window) and claude-ui tests/develop.test.ts (preview mirror of bypassRefusal).

## How it was run

cargo test -q -p claude-rust-core (in claude-rust) and npx tsx --test tests/develop.test.ts (in claude-ui)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 38, failed 0, skipped 0 (tests); exit code 0; duration 40.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash -c 'cd claude-rust && cargo test -q -p claude-rust-core && cd ../claude-ui && npx tsx --import ./tests/support/register.mjs --test tests/develop.test.ts'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_212159Z_command-risk_7b4eba4`
