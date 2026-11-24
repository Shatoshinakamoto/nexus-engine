# 2026-11-24_093008Z_proxy_822a5ce — proxy, runtime, P2P-AI profile and store tests after approvals, per-session folders and the profile

- **Date (UTC) / duration:** 2026-11-24T09:30:08Z / 18.6 s
- **Requested by / task or thread:** desktop plan PR 6 step 3
- **Commit / branch / PR:** 822a5ce5ed9f1718a45a4ae849995c53c00b8db0 / PR #19
- **Area / components under test:** proxy (integration test)
- **Machine:** cloud container

## What was tested and why

Backend ideas 11 (proxy side), 13 (C1-C8 on both services) and 58; regression of the rest of the crates.

## How it was run

cargo test on four crates; the profile tests start the real proxy and runtime binaries in the profile with a random token file on free loopback ports.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 168, failed 0, skipped 3 (tests); exit code 0; duration 18.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `822a5ce5ed9f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_093008Z_proxy_822a5ce`
