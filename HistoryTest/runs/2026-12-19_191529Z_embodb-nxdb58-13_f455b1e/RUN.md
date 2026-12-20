# 2026-12-19_191529Z_embodb-nxdb58-13_f455b1e — NXDB-58.13: embodied routes on the NXDB body backend

- **Date (UTC) / duration:** 2026-12-19T19:15:29Z / 1.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f455b1e2373404b89337f095462dc1b12376a122 / claude/project-thread-qfx7ch (PR 504)
- **Area / components under test:** embodb-nxdb58-13 (integration test)
- **Machine:** cloud container

## What was tested and why

Runtime /v1/nexus/embodb routes with backend nxdb: read-only tools, write refusal, observe/record/plan, skill runs, tasks, competence, trails, vox_check, bad arguments, status detail, switch back to embodb, folder modes; plus the existing embodb HTTP tests and the embodb_nxdb unit test.

## How it was run

cargo test -p nexus-runtime on the embodb HTTP tests and the embodb_nxdb unit test, nxdb helper from nexus-database main 4d21fbe (release build), Landlock ABI 7

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0; exit code 0; duration 1.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f455b1e23734` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_191529Z_embodb-nxdb58-13_f455b1e`
