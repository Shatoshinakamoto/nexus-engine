# 2026-12-02_204405Z_e2e_4eb55d3 — Full 4-tier opaque-box E2E suite (Windows pc, 2026-12-02)

- **Date (UTC) / duration:** 2026-12-02T20:44:05Z / 174.7 s
- **Requested by / task or thread:** Pass 3 M# reconciliation verification
- **Commit / branch / PR:** 4eb55d342352bdc6997efe1bf65895d1fda2f9ff (plus uncommitted changes) / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Verify all 4 E2E tiers across F-01..F-20 on Windows host after Pass 2/3 sync.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 174.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `4eb55d342352` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_204405Z_e2e_4eb55d3`
