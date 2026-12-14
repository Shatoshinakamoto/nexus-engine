# 2026-12-13_004637Z_develop-converge_97a7d96 — NTI-82 gate: converge adds the 3 planted unbuilt items and nothing built

- **Date (UTC) / duration:** 2026-12-13T00:46:37Z / 20.6 s
- **Requested by / task or thread:** NTI-82
- **Commit / branch / PR:** 97a7d96c42e1e4cd65e4abf987600522339d2835 / not recorded
- **Area / components under test:** develop-converge (integration test)
- **Machine:** cloud container

## What was tested and why

Gate for the Develop board Converge (NTI-82). tests/nti82_converge.rs copies the fixture shop (tests/fixtures/nti82-shop) to a scratch folder and puts 7 built items, 3 planted unbuilt items, 2 items without acceptance lines, 1 cancelled item and 1 item of another project on a fresh board. Plan gate: converge adds all 3 planted items and nothing that is built. Also: second run and dry run add nothing, a finished item turns built and names its open Left item, the failing-test option, links out of the folder not followed, model actor, unknown project, and the nexus-develop converge command (exit codes 0/1/2).

## How it was run

cargo test -p claude-rust-core --test nti82_converge (debug, -j 2, debug info off).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 20.6 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_004637Z_develop-converge_97a7d96`
