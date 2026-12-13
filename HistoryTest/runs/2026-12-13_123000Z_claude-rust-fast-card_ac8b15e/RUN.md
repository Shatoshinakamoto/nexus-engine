# 2026-12-13_123000Z_claude-rust-fast-card_ac8b15e — NTI-PC-8 Speed up rerun on Windows: 7B port, cargo check, Verify 4/4 (relayed result)

- **Date (UTC) / duration:** 2026-12-13T12:30:00Z / not recorded
- **Requested by / task or thread:** NTI-PC-8
- **Commit / branch / PR:** ac8b15e5 / not recorded
- **Area / components under test:** claude-rust-fast-card (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Windows rerun of the Develop > Speed up card after the agent loop fixes (truthful no-terminal message, check on request, repeat stop) on main ac8b15e5.

## How it was run

Owner PC, NEXUS Desktop at ac8b15e5, Qwen2.5-Coder 7B on the native runtime, Speed up: scan, Port (agent with cargo check --offline), Verify, Switch on, Disable. Only a written report reached this folder: raw logs stayed on the PC.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Port finished in 5 steps and 372 s; the agent's cargo check --offline passed; fast-anything Verify matched 4/4 recorded calls at 37.6x; Switch on and Disable restored the file byte for byte. Follow-ups found: (1) --offline needs the port's crates (pyo3) already in the cargo cache, a first-time user may fail; (2) the model's summary claimed it verified the port although its own verify call was refused.

passed 4, failed 0, skipped not counted.

## Failures and analysis

No failure in this run. The two follow-ups were fixed in the next commit (offline hint with the cargo fetch command; model summary shown labelled, never as the verdict).

## Verdict: pass

Every step the row asks for passed on the PC.

## How to reproduce

On Windows: package.mjs --cli --fast-anything, install, open Develop > Speed up on a Python project, port one hotspot with a 7B coder model, Verify, Switch on, Disable.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_123000Z_claude-rust-fast-card_ac8b15e`
