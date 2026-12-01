# 2026-12-01_153643Z_claude-ui-mpi-undo_6b36d53 — Desktop click-through: Add to answer and Undo added message on the real app core, proxy and native runtime

- **Date (UTC) / duration:** 2026-12-01T15:36:43Z / 110.2 s
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** 6b36d53c1185f316d089ae1bcdcc4f02928eb0a1 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui-mpi-undo (e2e test)
- **Machine:** cloud container

## What was tested and why

MPI-12 plus the RCR-6 undo follow-up in the desktop: real built claude-ui in Chromium, real app core (headless_bridge), release nexus-proxy (default 30 s upstream timeout) and native runtime with Qwen 2.5 0.5B Q8_0. Phase 1: Add to answer, the model answers BANANA. Phase 2: add a message and click Undo added message; the turn goes, the text returns to the composer, the model does not follow it.

## How it was run

nexus-runtime serve --models-dir <qwen folder> --port 11436 (default_max_tokens 400); nexus-proxy --port 11435 --runtime-url http://127.0.0.1:11436 --db-path <scratch>/proxy.db; headless_bridge <fresh data folder> 11500; npm run build in claude-ui.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 110.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6b36d53c1185` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_153643Z_claude-ui-mpi-undo_6b36d53`
