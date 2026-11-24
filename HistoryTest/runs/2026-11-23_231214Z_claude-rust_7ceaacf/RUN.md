# 2026-11-23_231214Z_claude-rust_7ceaacf — claude-rust parity tests against the TypeScript rules (12 tests)

- **Date (UTC) / duration:** 2026-11-23T23:12:14Z / 0.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The Rust core gives the same answers as the reviewed TypeScript code for the generated and hostile inputs in claude-rust/parity/fixtures.json. New: first_run_wizard_rules (search order and PATH filtering, folder and program path checks, the --version answer, Ollama parsers, the confirmation text for setup.checkProgram, engine state paths, the setupDone and engineStatePath settings) and studio_and_other_variant_imports (the Studio and other-variant mapping, with hostile files).

## How it was run

cargo test -p claude-rust-core --test parity in claude-rust.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231214Z_claude-rust_7ceaacf`
