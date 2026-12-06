# 2026-12-06_070946Z_claude-rust_6051747 — claude-rust core tests: local servers, GitLab/Gitea/Forgejo repositories

- **Date (UTC) / duration:** 2026-12-06T07:09:46Z / 4.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 6051747cc8a8e3679bfac1ae67ea4404afb12af3 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

core lib, bridge and parity tests after adding kinds local/gitlab/gitea, check_local_url, fetcher client_for (http only to local hosts), forge.rs and forge routing in github.* (each key only to its server)

## How it was run

cargo test -q in claude-rust/core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 226, failed 0, skipped 0 (tests); exit code 0; duration 4.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6051747cc8a8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_070946Z_claude-rust_6051747`
