# 2026-12-06_115205Z_router9_3b5b996 — nexus-router9 unit tests after GPU pool fit fix

- **Date (UTC) / duration:** 2026-12-06T11:52:05Z / not recorded
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** 3b5b996cfb8370c4186a209d00fff7787f3f4a70 / not recorded
- **Area / components under test:** router9 (unit test)
- **Machine:** cloud container

## What was tested and why

GPU-only budget for multi-model pools, measured sizes, ollama_parallel, apply vram_gb; bridge parity; UI.

## How it was run

cargo test -p nexus-router9; clippy -D warnings; claude-rust/core cargo test; claude-ui tsc + npm test.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

router9 31/31, clippy clean, core 213+13, UI 299 pass.

passed 556, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All pass.

## How to reproduce

Run the commands at this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/u3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_115205Z_router9_3b5b996`
