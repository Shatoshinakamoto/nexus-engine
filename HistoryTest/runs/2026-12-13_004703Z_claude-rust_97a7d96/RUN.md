# 2026-12-13_004703Z_claude-rust_97a7d96 — claude-rust-core lib + parity after NTI-82 (converge action, bridge and CLI)

- **Date (UTC) / duration:** 2026-12-13T00:47:03Z / 69.5 s
- **Requested by / task or thread:** NTI-82
- **Commit / branch / PR:** 97a7d96c42e1e4cd65e4abf987600522339d2835 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-rust-core library suite (includes develop_converge unit tests and the bridge develop tests that cover converge: model refused outside Bypass, non-boolean option refused, person converge adds the item, model converge inside the Bypass window) and the TypeScript/Rust parity test.

## How it was run

cargo test -p claude-rust-core --lib --test parity (debug, -j 2).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 524, failed 0, skipped 4 (tests); exit code 0; duration 69.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib --test parity

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_004703Z_claude-rust_97a7d96`
