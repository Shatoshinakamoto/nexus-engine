# 2026-12-01_103228Z_claude-ui-mpi-click_417301d — Desktop click-through of mid-prompt injection (MPI-12), cloud

- **Date (UTC) / duration:** 2026-12-01T10:32:28Z / 60.9 s
- **Requested by / task or thread:** Mid-prompt injection thread, MPI-12
- **Commit / branch / PR:** 417301d32f1f2ad1dae011e13f63db9c9a38f04d / claude/project-thread-i2euww
- **Area / components under test:** claude-ui-mpi-click (e2e test)
- **Machine:** cloud container

## What was tested and why

The real built claude-ui in Chromium, driving the real desktop app core (claude-rust App via core/examples/headless_bridge.rs, since no Tauri webview runs in the cloud), the real nexus-proxy (11435) and the native nexus-runtime (11436) with Qwen 2.5 0.5B Instruct Q8_0 GGUF loaded directly. Skip setup, open Chat, pick the model, send a long request, press Add to answer while the reply streams, and check the injected turn, the native mode, the injection confirmation and that the model followed the added message.

## How it was run

nexus-runtime serve --models-dir <scratch>/models --port 11436 (runtime config default_max_tokens=400 via POST /v1/nexus/runtime/config); nexus-proxy --port 11435 --runtime-url http://127.0.0.1:11436 --db-path <scratch>/proxy.db; headless_bridge <fresh scratch data folder> 11500; npm run build in claude-ui; then the command below. Model: qwen2.5-0.5b-instruct-q8_0.gguf (Qwen/Qwen2.5-0.5B-Instruct-GGUF, not committed). Screenshots in artifacts/, report/checks/events in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 60.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `417301d32f1f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/01-home.png`: other evidence
- `artifacts/02-chat.png`: other evidence
- `artifacts/03-streaming.png`: other evidence
- `artifacts/04-after.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/checks.json`: result file
- `results/events.json`: result file
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_103228Z_claude-ui-mpi-click_417301d`
