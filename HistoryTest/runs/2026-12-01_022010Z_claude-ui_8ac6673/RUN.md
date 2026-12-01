# 2026-12-01_022010Z_claude-ui_8ac6673 — claude-ui tests and typecheck with Add to answer (MPI-12)

- **Date (UTC) / duration:** 2026-12-01T02:20:10Z / 9.5 s
- **Requested by / task or thread:** MPI mid-prompt injection
- **Commit / branch / PR:** 8ac6673bf55eb796352040ca473aa76ee31bd0d0 (plus uncommitted changes) / claude/project-thread-i2euww
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

UI unit tests (bridge allow-list includes chat.inject) after the Add to answer change.

## How it was run

npm test in claude-ui/ (typecheck run separately: clean)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 205, failed 0, skipped 1 (tests); exit code 0; duration 9.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8ac6673bf55e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_022010Z_claude-ui_8ac6673`
