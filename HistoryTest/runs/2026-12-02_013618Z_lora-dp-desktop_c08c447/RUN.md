# 2026-12-02_013618Z_lora-dp-desktop_c08c447 — LoRA DP desktop: UI unit tests, claude-rust core, parity

- **Date (UTC) / duration:** 2026-12-02T01:36:18Z / 19.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c08c447 / claude/project-thread-ys5ujq
- **Area / components under test:** lora-dp-desktop (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui unit suite (new loraDpFields and loraTrain key tests), claude-rust core tests, parity fixtures check

## How it was run

npm test in claude-ui; cargo test -p nexus-desktop-core equivalent in claude-rust/core; generate-fixtures --check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 237, failed 0, skipped 0 (tests); exit code 0; duration 19.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c08c447` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_013618Z_lora-dp-desktop_c08c447`
