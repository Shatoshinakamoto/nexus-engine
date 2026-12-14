# 2026-12-12_130108Z_runtime-mirage_079de45 — Mirage masks/route + CQ3 cold-expert copies: unit tests

- **Date (UTC) / duration:** 2026-12-12T13:01:08Z / 240.9 s
- **Requested by / task or thread:** Mirage vision thread
- **Commit / branch / PR:** 079de451f9980d1575ce08335c207b2bf32ab689 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mirage (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests for the new native mask geometry (marching squares outlines, holes excluded, NaN-safe, bitmap RLE, format allow-list), the Mirage HTTP route helpers (model-name allow-list, missing folder, non-image refusal, unknown JSON fields) and the elastic expert store's new CQ3 copy kind (CQ3 vs Q2A error on heavy-tailed weights, 128-alignment fallback, bad sizes refused, settings parser), plus the ignored matvec speed bench.

## How it was run

cargo test --release -p nexus-runtime --lib vision_mirage and neuro_elastic -- --include-ignored --nocapture

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 0 (tests); exit code 0; duration 240.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib vision_mirage; cargo test --release -p nexus-runtime --lib neuro_elastic -- --include-ignored --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130108Z_runtime-mirage_079de45`
