# 2026-12-13_005140Z_develop-converge_d2d4538 — NTI-82 gate after the not-read count: 3 planted unbuilt items added, nothing built

- **Date (UTC) / duration:** 2026-12-13T00:51:40Z / 0.7 s
- **Requested by / task or thread:** NTI-82
- **Commit / branch / PR:** d2d453862992761da185f490fc2003b3ed5cff7f / not recorded
- **Area / components under test:** develop-converge (integration test)
- **Machine:** cloud container

## What was tested and why

Same gate as run 2026-12-13_004637Z_develop-converge_97a7d96 after adding codeNotRead (code files over the 1 MiB read cap or not text are counted and reported). Adds a test that a definition in a file over 1 MiB is reported missing with codeNotRead 1, and checks codeNotRead 0 in the gate.

## How it was run

cargo test -p claude-rust-core --test nti82_converge (debug, -j 2, debug info off).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --test nti82_converge

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_005140Z_develop-converge_d2d4538`
