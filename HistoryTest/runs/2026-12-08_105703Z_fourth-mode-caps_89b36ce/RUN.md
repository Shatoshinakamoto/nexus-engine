# 2026-12-08_105703Z_fourth-mode-caps_89b36ce — Domain XIV batch 3 layer grid

- **Date (UTC) / duration:** 2026-12-08T10:57:03Z / 8.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 89b36ce39416fab14d5430307695bda0c6b5fdd0 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Quality layer loop over 62 grid endpoints incl. resize-inflight, compile-rules, grammar

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 8.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `89b36ce39416` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_105703Z_fourth-mode-caps_89b36ce`
