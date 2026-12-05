# 2026-12-03_222636Z_claude-ui-mpx-click_9020dba — Desktop click-through of follow-ups, context updates, queued undo, sentence-end boundary, and Keep going (MPX-5/MPX-6)

- **Date (UTC) / duration:** 2026-12-03T22:26:36Z / 375.5 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-5/MPX-6
- **Commit / branch / PR:** 9020dbad84a5bdeb527902c16662fb40d63f6fb9 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui-mpx-click (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Real built claude-ui in Chromium against headless_bridge (claude-rust App), nexus-proxy, and native nexus-runtime (llama3.2-1b GGUF) on Windows PC: (a) After this answer follow-up, (b) Add context keep going, (c) Undo queued follow-up, (d) At sentence end boundary injection (MPX-6), and (e) Keep going (+256).

## How it was run

nexus-runtime serve --models-dir <scratch>/models --port 11436 (default_max_tokens=800); nexus-proxy --port 11435 --runtime-url http://127.0.0.1:11436 --db-path <scratch>/proxy.db; headless_bridge <fresh scratch data folder> 11500; npm run build in claude-ui; node tests/mpi-desktop-click.mjs --bridge 11500 --model llama3.2-1b --mpx-only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 375.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `9020dbad84a5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/mpx-click/01-home.png`: other evidence
- `artifacts/mpx-click/02-chat.png`: other evidence
- `artifacts/mpx-click/07-follow-up-queued.png`: other evidence
- `artifacts/mpx-click/08-follow-up-done.png`: other evidence
- `artifacts/mpx-click/09-context-done.png`: other evidence
- `artifacts/mpx-click/10-undo-queued.png`: other evidence
- `artifacts/mpx-click/11-boundary-done.png`: other evidence
- `artifacts/mpx-click/12-keep-going-done.png`: other evidence
- `artifacts/mpx-click/checks.json`: other evidence
- `artifacts/mpx-click/events.json`: other evidence
- `artifacts/mpx-click/report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-03_222636Z_claude-ui-mpx-click_9020dba`
