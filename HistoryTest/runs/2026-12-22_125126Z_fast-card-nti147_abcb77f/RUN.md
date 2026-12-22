# 2026-12-22_125126Z_fast-card-nti147_abcb77f — NTI-147 second half: msvc toolchain pick and hint for the Speed up card (unit tests)

- **Date (UTC) / duration:** 2026-12-22T12:51:26Z / 0.3 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** abcb77f92e86b1b03b8aad4e4a9151f9677316c3 / not recorded
- **Area / components under test:** fast-card-nti147 (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the Speed up card's pure code after NTI-147: the msvc toolchain is picked only when rustup's default is a Windows gnu toolchain and the person set none; hostile folder names are refused; the settings file is read with a size cap; the libnode.dll failure gets a plain-words hint. The Windows run itself is a PC check.

## How it was run

cargo test -p claude-rust-core --lib fast (Linux cloud container; the pick is plain code and runs on any system, the bridge only applies it on Windows).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 1 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib fast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125126Z_fast-card-nti147_abcb77f`
