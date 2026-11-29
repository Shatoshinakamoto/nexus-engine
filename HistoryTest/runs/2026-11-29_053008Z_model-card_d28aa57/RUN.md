# 2026-11-29_053008Z_model-card_d28aa57 — Model Card adapter + UI and core suites

- **Date (UTC) / duration:** 2026-11-29T05:30:08Z / 54.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d28aa57ea8e3051554469630e482c78902db0bb3 / claude/project-thread-yvsmdq
- **Area / components under test:** model-card (unit test)
- **Machine:** cloud container

## What was tested and why

adaptExplained/adaptFit map the runtime's real explain answer (fixture captured from the release runtime) to the Model Card (MA-17)

## How it was run

claude-ui npm test + tsc, claude-rust-core tests, parity fixtures, runtime tag_routes

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 184, failed 0, skipped 0 (tests); exit code 0; duration 54.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d28aa57ea8e3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_053008Z_model-card_d28aa57`
