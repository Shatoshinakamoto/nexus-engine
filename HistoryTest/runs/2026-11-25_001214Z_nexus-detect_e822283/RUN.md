# 2026-11-25_001214Z_nexus-detect_e822283 — UNX-FMT-03/04 header readers: cargo test --workspace

- **Date (UTC) / duration:** 2026-11-25T00:12:14Z / 7.1 s
- **Requested by / task or thread:** roadmap thread, UNX-FMT-03 and UNX-FMT-04
- **Commit / branch / PR:** e822283421177f0ed9c217b344d2a4737da16f12 / claude/project-thread-acop9g
- **Area / components under test:** nexus-detect (unit test)
- **Machine:** cloud container

## What was tested and why

Whole Rust workspace with the bounded GGUF metadata reader and the strict safetensors header reader in nexus-detect, including hostile-header unit tests and differential tests against the nexus-ollama readers.

## How it was run

cargo test --workspace on Linux x86_64, stable toolchain

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 297, failed 0, skipped 4 (tests); exit code 0; duration 7.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e82228342117` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_001214Z_nexus-detect_e822283`
