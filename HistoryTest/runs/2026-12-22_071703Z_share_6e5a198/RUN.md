# 2026-12-22_071703Z_share_6e5a198 — CSH-13 recruit action and publisher-away mode

- **Date (UTC) / duration:** 2026-12-22T07:17:03Z / 6.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 6e5a1983acc87c38db53723df95a9831220e14ae / not recorded
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-share recruit.rs (away requests, pick), CLI away/recruit, nexus share pass-through

## How it was run

cargo test/clippy/fmt + claude-rust share_cli tests + CLI check script

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 78, failed 0, skipped 0 (tests); exit code 0; duration 6.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/csh22/run13.sh (script text in NOTES)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_071703Z_share_6e5a198`
