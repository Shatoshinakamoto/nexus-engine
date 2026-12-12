# 2026-12-12_221856Z_command-risk_9ba4644 — NTI-85: claude-rust-core tests (folder-aware checkout tier, agent asks for a file checkout with a warning)

- **Date (UTC) / duration:** 2026-12-12T22:18:56Z / 61.6 s
- **Requested by / task or thread:** NTI-85 folder-aware risk tiers
- **Commit / branch / PR:** 9ba464464e9a4824beb004ac91318a5526a417d5 / not recorded
- **Area / components under test:** command-risk (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core unit and integration tests after NTI-85; new tests checkout_of_a_file_is_destructive_and_a_branch_switch_is_not (command_risk) and checkout_of_a_project_file_is_asked_as_destructive (agent_cli).

## How it was run

cargo test -p claude-rust-core -j 2 in claude-rust/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 440, failed 1, skipped 1 (tests); exit code 101; duration 61.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_221856Z_command-risk_9ba4644`
