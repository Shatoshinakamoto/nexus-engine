# 2026-12-07_230759Z_claude-ui_b98b2dd — Desktop: claude-ui typecheck + tests, i18n check, claude-rust-core tests incl. parity

- **Date (UTC) / duration:** 2026-12-07T23:07:59Z / 74.6 s
- **Requested by / task or thread:** thread: Add .dbrt database model format to desktop
- **Commit / branch / PR:** b98b2ddce5090089caa76710dd214f1206a0bc40 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Window and shell changes: .dbrt model format, Convert output .dbrt and repack of NEXUS containers, Category database step, catdb bridge actions (allow-listed ops, keys picked) in both shells, regenerated parity fixtures.

## How it was run

cd claude-ui && npm ci && npx tsc -p tsconfig.json --noEmit && npm test && npm run check:i18n; parity fixtures checked with tsx parity/generate-fixtures.ts --check; cargo test -p claude-rust-core (claude-rust workspace). The Tauri shell (src-tauri) does not build in the cloud (no GTK); its one-line change is a PC check.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 375, failed 0, skipped 1 (tests); exit code 0; duration 74.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b98b2ddce509` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_230759Z_claude-ui_b98b2dd`
