# 2026-11-30_113243Z_claude-rust_dbfc23b — claude-rust core + shell tests: model intake, models.pick, chat pictures, parity

- **Date (UTC) / duration:** 2026-11-30T11:32:43Z / 9.1 s
- **Requested by / task or thread:** Bring all new features into the desktop app
- **Commit / branch / PR:** dbfc23b09861a178aaa1c9422caeb8dfc11ca677 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core unit and parity tests (model_intake, Ollama blobs, chat picture validation, 50 bridge methods) and the Tauri shell's tests after enabling the native drop handler and file pickers.

## How it was run

cargo test -p claude-rust-core && cargo test -p claude-rust in claude-rust/ (GTK/WebKitGTK dev packages installed)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 197, failed 0, skipped 0 (tests); exit code 0; duration 9.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dbfc23b09861` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_113243Z_claude-rust_dbfc23b`
