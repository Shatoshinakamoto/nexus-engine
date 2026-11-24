# 2026-11-24_235615Z_nexus-ollama_cd91827 — UNX-FMT-02 unified loader: cargo test --workspace

- **Date (UTC) / duration:** 2026-11-24T23:56:15Z / 21.7 s
- **Requested by / task or thread:** roadmap thread, UNX-FMT-02
- **Commit / branch / PR:** cd91827c88cc50b2c40eb67dcfacb78c1c4498a4 / claude/project-thread-acop9g
- **Area / components under test:** nexus-ollama (unit test)
- **Machine:** cloud container

## What was tested and why

Whole Rust workspace after adding the unified .nexus/.nxm loader, including its unit tests (container.rs) and the new runtime integration test tests/unified_loader.rs, plus the golden container corpus.

## How it was run

cargo test --workspace on Linux x86_64, stable toolchain

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 267, failed 0, skipped 4 (tests); exit code 0; duration 21.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cd91827c88cc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_235615Z_nexus-ollama_cd91827`
