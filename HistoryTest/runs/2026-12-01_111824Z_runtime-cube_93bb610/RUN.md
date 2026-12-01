# 2026-12-01_111824Z_runtime-cube_93bb610 — nexus-runtime full test suite with RCR-8 early-exit drafts

- **Date (UTC) / duration:** 2026-12-01T11:18:24Z / 285.6 s
- **Requested by / task or thread:** RCR-8 cube folding
- **Commit / branch / PR:** 93bb6101378b93a3e1feaec618928ca0af83805a (plus uncommitted changes) / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite after adding early-exit self-speculation (RCR-8).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1051, failed 0, skipped 6 (tests); exit code 0; duration 285.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `93bb6101378b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_111824Z_runtime-cube_93bb610`
