# 2026-12-01_041421Z_runtime_3ef6fe3 — nexus-runtime full suite with OGEC-6 (native TTS), live Parler engine test enabled

- **Date (UTC) / duration:** 2026-12-01T04:14:21Z / 337.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3ef6fe33b4213cefe5a686214b4f989774799d94 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime unit and integration tests in release mode, including ogec_tts::tests live test (NEXUS_PARLER_DIR set).

## How it was run

cargo test --release -p nexus-runtime --all-targets

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 982, failed 0, skipped 6 (tests); exit code 0; duration 337.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3ef6fe33b421` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_041421Z_runtime_3ef6fe3`
