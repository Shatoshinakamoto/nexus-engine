# 2026-12-13_003115Z_browser-agent-desktop_58891b4 — NTI-78 nexus-browse --approval-pipe flag surface (no browser)

- **Date (UTC) / duration:** 2026-12-13T00:31:15Z / 0.1 s
- **Requested by / task or thread:** NTI-78
- **Commit / branch / PR:** 58891b4e / not recorded (test harness at 5616703f)
- **Area / components under test:** browser-agent-desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

The new flag is listed, cannot be combined with --deny-all, and a --task=VALUE starting with '-' stays a value (the desktop passes every value as --flag=value, CWE-88).

## How it was run

scripts/research/nti78_cli_smoke.sh <abs target/debug/nexus-browse> (Chromium path does not exist, so no browser starts).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build -p nexus-proxy --bin nexus-browse && scripts/research/nti78_cli_smoke.sh $PWD/target/debug/nexus-browse

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_003115Z_browser-agent-desktop_58891b4`
