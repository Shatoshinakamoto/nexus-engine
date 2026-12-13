# 2026-12-13_095332Z_claude-rust-package_7bcd297 — cli-programs tests incl. Windows Python lookup order

- **Date (UTC) / duration:** 2026-12-13T09:53:32Z / 0.3 s
- **Requested by / task or thread:** Windows installer build
- **Commit / branch / PR:** 7bcd297553a9fa3cb61ef7ff17f2d25681044076 / not recorded
- **Area / components under test:** claude-rust-package (unit test)
- **Machine:** cloud container

## What was tested and why

package.mjs used python3 (Windows Store alias, exit 9009); the lookup order py -3, python, python3 is unit-tested here. The real Windows run is the PC installer build.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7bcd297553a9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_095332Z_claude-rust-package_7bcd297`
