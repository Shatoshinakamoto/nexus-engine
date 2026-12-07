# 2026-12-07_104219Z_merge-check_0089c13 — Post-merge check of main before the PC pass (drive safeguards + diagnostics areas)

- **Date (UTC) / duration:** 2026-12-07T10:42:19Z / 545.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0089c137521f3e62d66028f257af36ab3dd536b9 (plus uncommitted changes) / not recorded
- **Area / components under test:** merge-check (integration test)
- **Machine:** cloud container

## What was tested and why

No conflict markers on main; workspace builds; nexus-ollama lib; nexus-runtime lib + my route/task tests; claude-ui typecheck + suite; desktop core; HistoryTest and benchmark archive verify

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 355, failed 0, skipped 0 (tests); exit code 0; duration 545.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0089c137521f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_104219Z_merge-check_0089c13`
