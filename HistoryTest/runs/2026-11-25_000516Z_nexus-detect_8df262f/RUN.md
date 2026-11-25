# 2026-11-25_000516Z_nexus-detect_8df262f — UNX-DET-01/02 nexus-detect crate: cargo test --workspace

- **Date (UTC) / duration:** 2026-11-25T00:05:16Z / 6.4 s
- **Requested by / task or thread:** roadmap thread, UNX-DET-01 and UNX-DET-02
- **Commit / branch / PR:** 8df262f315e57e763cc9651fb69ae1e0b9468349 / claude/project-thread-acop9g
- **Area / components under test:** nexus-detect (unit test)
- **Machine:** cloud container

## What was tested and why

Whole Rust workspace with the new nexus-detect crate: acquisition (link rule, traversal, FIFOs, caps), registry validation, ZIP and tar header readers, and the sniffer abuse cases of page 04 section 13.

## How it was run

cargo test --workspace on Linux x86_64, stable toolchain

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 287, failed 0, skipped 4 (tests); exit code 0; duration 6.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8df262f315e5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_000516Z_nexus-detect_8df262f`
