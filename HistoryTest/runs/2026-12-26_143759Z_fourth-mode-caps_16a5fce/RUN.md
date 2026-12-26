# 2026-12-26_143759Z_fourth-mode-caps_16a5fce — Fourth mode: proxy engine columns incl. GET cancel (CAP-16360, 16385)

- **Date (UTC) / duration:** 2026-12-26T14:37:59Z / 170.8 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** 16a5fcea28696c966804b7dfe5220f1a239f0f6e / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

The proxy engine-quality tests, after the cancel test became a plain #[test].

## How it was run

cargo test on the file, debug build.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 170.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `16a5fcea2869` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143759Z_fourth-mode-caps_16a5fce`
