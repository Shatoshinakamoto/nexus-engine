# 2026-12-21_040257Z_claude-rust_50fad37 — Local replay of ci.yml desktop job with the nexus a2a client

- **Date (UTC) / duration:** 2026-12-21T04:02:57Z / 86.4 s
- **Requested by / task or thread:** Evaluate A2A protocol support thread (A2A-2)
- **Commit / branch / PR:** 50fad37586cba43595b8c8d212067b341ccf5fc5 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

Owner rule: a repo's GitHub Actions must pass locally before push. Replays the ci.yml desktop job (claude-ui and claude-rust npm ci, claude-ui typecheck/test/i18n, claude-rust npm test, cargo test --locked -p claude-rust-core) at the A2A-2 commit, which adds claude-rust/core/src/a2a_client.rs (8 unit tests incl. Go-signed card interop) and tests/a2a_client_e2e.rs (mock A2A agent on loopback).

## How it was run

bash /tmp/desktopjob.sh (each step, exit non-zero if any fails); CARGO_PROFILE_*_DEBUG=0 CARGO_INCREMENTAL=0 to fit the cloud disk.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 0 (tests); exit code 0; duration 86.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `50fad37586cb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_040257Z_claude-rust_50fad37`
