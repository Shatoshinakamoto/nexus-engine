# 2026-11-30_235931Z_runtime_f9599a1 — Split GGUF sets after rebase on main (ed5151c)

- **Date (UTC) / duration:** 2026-11-30T23:59:31Z / 72.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f9599a1af39e41cac52f13d9821149dfc3f90e2b / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-ollama, nexus-runtime lib and direct_load suites after rebasing the split-GGUF change on main.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 832, failed 0, skipped 3 (tests); exit code 0; duration 72.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f9599a1af39e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_235931Z_runtime_f9599a1`
