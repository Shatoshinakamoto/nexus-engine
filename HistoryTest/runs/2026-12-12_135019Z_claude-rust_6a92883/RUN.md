# 2026-12-12_135019Z_claude-rust_6a92883 — NTI-68 refusals stick for the run: claude-rust-core lib suite

- **Date (UTC) / duration:** 2026-12-12T13:50:19Z / 31.1 s
- **Requested by / task or thread:** NTI-68 (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 6a92883e8841daffee8187fa8ce213053205d981 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

StickyApprover wraps the nexus agent's approver: the same refused request is not asked again, quiet after 3 refusals, final-refusal text reaches the model. New tests sticky_approver_remembers_refusals_and_goes_quiet and a_refused_command_is_not_asked_again_in_the_run; whole core lib suite for regressions.

## How it was run

cargo test -p claude-rust-core --lib (Linux x86_64 cloud, debug)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 373, failed 0, skipped 0 (tests); exit code 0; duration 31.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_135019Z_claude-rust_6a92883`
