# 2026-12-01_151501Z_runtime_c035108 — Regression after merging main again (RCR-8, NT-08, MPI-12): nexus-ollama all tests, nexus-runtime lib + related integrat

- **Date (UTC) / duration:** 2026-12-01T15:15:01Z / 181.8 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3, NRT-4, NRT-7)
- **Commit / branch / PR:** c03510856a43c83d59f4f6e8390dff1cc852f3c4 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Main moved while PR 431 was open (RCR-8 cube folding touches engine.rs); checks the merged tree before merging.

## How it was run

Real Qwen3.5-0.8B Q8_0 GGUF via NEXUS_REAL_QWEN35_GGUF; other real-model tests skip.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 948, failed 0, skipped 3 (tests); exit code 0; duration 181.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c03510856a43` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_151501Z_runtime_c035108`
