# 2026-12-12_123541Z_fourth-mode-caps_a0a3f10 — XIV quality 22 policy hooks + proxy quality 20 on every grid endpoint

- **Date (UTC) / duration:** 2026-12-12T12:35:41Z / 12.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a0a3f10f4ff6a1ed8de88c88f44e184e5968a9b9 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Domain XIV quality-layer contract tests (runtime + proxy)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (tests); exit code 0; duration 12.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a0a3f10f4ff6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123541Z_fourth-mode-caps_a0a3f10`
