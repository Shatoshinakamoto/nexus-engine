# 2026-11-24_192745Z_security-scan_1dcb0b2 — OSV lookup of the SignPath GitHub action

- **Date (UTC) / duration:** 2026-11-24T19:27:45Z / 0.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1dcb0b2531018364bdedd7558041c1a6a1f3c48a / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Known advisories for signpath/github-action-submit-signing-request (pinned v3.2, a2c5b60) in OSV.dev, which carries GitHub Advisory Database entries for GitHub Actions

## How it was run

artifacts/osv_action_query.py: POST https://api.osv.dev/v1/query for both spellings of the name

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1dcb0b253101` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/osv_action_query.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_192745Z_security-scan_1dcb0b2`
