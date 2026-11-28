# 2026-11-28_121624Z_workspace_8a63875 — Full Rust workspace run after the build, seccomp, supervisor and Hub transport fixes

- **Date (UTC) / duration:** 2026-11-28T12:16:24Z / 33.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8a638752bdf750487842970288738f3e4ea286ba (plus uncommitted changes) / not recorded
- **Area / components under test:** workspace (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test --workspace --no-fail-fast at commit 8a63875 (branch claude/project-thread-acop9g on main fa52c63)

## How it was run

cargo test --workspace --no-fail-fast in the cloud container, Rust 1.97.0; the live Hub test stays ignored here and has its own run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 954, failed 0, skipped 14 (tests); exit code 0; duration 33.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8a638752bdf7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_121624Z_workspace_8a63875`
