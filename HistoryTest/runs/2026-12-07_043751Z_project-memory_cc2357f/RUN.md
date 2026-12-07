# 2026-12-07_043751Z_project-memory_cc2357f — Project memory snapshot: sync tool security tests, check, gitleaks

- **Date (UTC) / duration:** 2026-12-07T04:37:51Z / 0.7 s
- **Requested by / task or thread:** thread: Copy project memory into each repo
- **Commit / branch / PR:** cc2357ffafec5cda28bfb8c78a1cbcc275209ab9 / not recorded
- **Area / components under test:** project-memory (unit test)
- **Machine:** cloud container

## What was tested and why

Security unit tests of scripts/sync_project_memory.py (redaction, leak gate, tamper detection, hostile inputs), then check of docs/project-memory (hashes + redaction) and a gitleaks scan of the folder.

## How it was run

python3 -I scripts/test_sync_project_memory.py; python3 -I scripts/sync_project_memory.py check; gitleaks 8.30.1 (built from source) detect --no-git --source docs/project-memory --redact

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0; exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cc2357ffafec` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_043751Z_project-memory_cc2357f`
