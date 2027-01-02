# 2026-12-26_173534Z_share_0941190 — Real runtime gates: newer versions, keys, publishing

- **Date (UTC) / duration:** 2026-12-26T17:35:34Z / 11.1 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 0941190ea603585ff61b6ce1072e065b52ef4500 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

the older hub gates after the merge

## How it was run

debug programs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 112, failed 0, skipped 0 (packages); exit code 0; duration 11.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

scripts/real/csh_update_check.sh, csh_keys_check.sh, csh_publish_wizard_check.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173534Z_share_0941190`
