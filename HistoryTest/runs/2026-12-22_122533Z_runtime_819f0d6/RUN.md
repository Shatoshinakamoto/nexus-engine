# 2026-12-22_122533Z_runtime_819f0d6 — FocusQueue licence correction: registry tests, lint, site and roadmap checks

- **Date (UTC) / duration:** 2026-12-22T12:25:33Z / 25.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 819f0d64c779955eefaf9269d49de396f4efe8ea / claude/project-thread-y2fgpw
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The ecosystem registry tests of nexus-runtime after the FocusQueue entry became spdx NONE / IdeasOnly, the format and lint of that crate, the public site checks, the roadmap link check, the roadmap inventory freshness, the scope coverage audit and the E2E suite validation.

## How it was run

cargo test -p nexus-runtime --lib ecosystem_interop_and_mesh; rustfmt --check on the changed file; cargo clippy -p nexus-runtime --lib -- -D warnings -A unknown-lints (the local clippy 0.1.97 does not know a lint that main allows by name, so unknown lints are allowed); then the site and roadmap scripts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 25.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out the commit and run the command in command.txt from the repository root.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_122533Z_runtime_819f0d6`
