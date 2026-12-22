# 2026-12-22_153209Z_claude-rust_b2740c8 — Dialogs name the real protection; --sandbox on refuses without a sandbox

- **Date (UTC) / duration:** 2026-12-22T15:32:09Z / not recorded
- **Requested by / task or thread:** Fix false safety claims thread
- **Commit / branch / PR:** b2740c87266c39399994b5a7ca6af4d0ac5790f2 / claude/project-thread-l0hj4z
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The worker dialog, the agent's command question, run-code and local connectors claim a sandbox or a closed network only where bubblewrap or Seatbelt provides it, and --sandbox on refuses under a Windows Job Object. Includes real bubblewrap runs.

## How it was run

CI desktop job replayed: claude-ui typecheck, tests and i18n check, packaging tests, cargo test --locked -p claude-rust-core with bubblewrap 0.9.0 installed. Then E2E tiers 1 and 2 with debug binaries (first run failed 8 F-18 tests because the weight compiler's Python packages were not installed; they pass after installing them).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-ui 664 passed; packaging 42 passed; claude-rust-core 698 passed, 0 failed; E2E tier 1 100/100 and tier 2 100/100 (F-18 re-run after setup).

passed 1404, failed 0, skipped not counted.

## Failures and analysis

None in the product. The Windows wording and refusal are checked as pure functions on Linux; a run on a Windows PC is still to do.

## Verdict: pass

No reason recorded.

## How to reproduce

Run the commands above in a checkout with Node 22, Rust 1.100.1 and bubblewrap installed.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/desktop.log`: log of the run
- `logs/repo.log`: log of the run
- `logs/tiers.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_153209Z_claude-rust_b2740c8`
