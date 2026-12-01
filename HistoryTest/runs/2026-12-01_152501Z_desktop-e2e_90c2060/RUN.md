# 2026-12-01_152501Z_desktop-e2e_90c2060 — Windows PC real-window click-through on the GPU-safe code (A: drive)

- **Date (UTC) / duration:** 2026-12-01T15:25:01Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 90c206010a2f9f757c459f61809d87ad2a6c351a / not recorded
- **Area / components under test:** desktop-e2e (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Re-ran the NEXUS Desktop click-through on the owner's Windows PC after the GPU check froze the display in the earlier PC run. Covers every desktop parity part 2 screen plus MPI-12, and confirms Test GPUs once on the real GPUs.

## How it was run

Remote Control on the owner's PC: worktree at the commit on A:, release builds into A:, node tests/e2e/tauri-native-clickthrough.mjs with --lora, --lora-base, --audio-models, --work A:\nexus-tests\ct

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

15 passed, 0 failed in 458 s. GPU: RX 7900 XT passed, RX 580 failed parity (reason not shown); benchmark on the 7900 XT matched the CPU. No display-driver events in the System log during the run.

passed 15, failed 0, skipped not counted.

## Failures and analysis

None in the test. Known issues: the RX 580 fails the strict parity check (not investigated); two test detail captures were wrong (fixed in the next commit).

## Verdict: pass

No reason recorded.

## How to reproduce

See How; outputs on the PC under A:\nexus-tests\ct-out-90c2060.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_152501Z_desktop-e2e_90c2060`
