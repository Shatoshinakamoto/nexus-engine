# 2026-11-28_154754Z_w1-ram-probe_48a8747 — w1-ram-probe

- **Date (UTC) / duration:** 2026-11-28T15:47:54Z / 48.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 48a8747 / not recorded
- **Area / components under test:** w1-ram-probe (unit test)
- **Machine:** cloud container

## What was tested and why

RAM probe parsers (macOS sysctl/vm_stat) and platform probe not returning the 4 GiB fallback; workspace tests build

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 48.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `48a8747` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_154754Z_w1-ram-probe_48a8747`
