# 2026-11-23_231215Z_claude-rust_7ceaacf — Parity fixtures are up to date with the TypeScript rules

- **Date (UTC) / duration:** 2026-11-23T23:12:15Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (scan test)
- **Machine:** cloud container

## What was tested and why

That claude-rust/parity/fixtures.json is byte-identical to what the generator writes from the current TypeScript modules, with the new first-run and import sections, so the parity tests above test the code as it is.

## How it was run

claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check from the repository root; writes nothing.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231215Z_claude-rust_7ceaacf`
