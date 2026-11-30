# 2026-11-30_123054Z_desktop-native_c020320-6 — Desktop native click-through run 6 (Held matched a label)

- **Date (UTC) / duration:** 2026-11-30T12:30:54Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c020320 / not recorded
- **Area / components under test:** desktop-native (e2e test)
- **Machine:** cloud container

## What was tested and why

Real-window click-through of NEXUS Desktop (Tauri, Linux) on the native NEXUS runtime with a real model (Qwen2.5 0.5B Instruct q8_0 GGUF, 676 MB, from Hugging Face). No Ollama, no llama.cpp, no mock upstream. Owner request 2026-11-30: full click-throughs of the desktop app with real models on the native runtime.

## How it was run

xvfb-run + dbus-run-session, WebKitWebDriver with TAURI_WEBVIEW_AUTOMATION, native GTK dialogs answered with xdotool. Run as an ordinary test account. App: claude-rust debug build; services: nexus-proxy and nexus-runtime release builds. Checks: start, Convert via Browse folder, Chat, Train LoRA + Inspect + Use in chat, Merge (SLERP), view tour.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Convert, Chat (Paris is the capital of France), Merge and tour passed.

passed 5, failed 1, skipped not counted.

## Failures and analysis

Test fault: the 'Held' regex matched the field label 'Held-out data' while training was still running.

## Verdict: fail

Harness regex bug.

## How to reproduce

cd claude-rust && xvfb-run -a -s '-screen 0 1440x1000x24' dbus-run-session -- node tests/e2e/tauri-native-clickthrough.mjs --model /abs/qwen2.5-0.5b-instruct-q8_0.gguf --app target/debug/claude-rust --services ../target/release

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/screens/01-start.png`: other evidence
- `artifacts/screens/02-browse-folder.png`: other evidence
- `artifacts/screens/03-convert-queue.png`: other evidence
- `artifacts/screens/04-converted.png`: other evidence
- `artifacts/screens/05-chat-native.png`: other evidence
- `artifacts/screens/06-train-form.png`: other evidence
- `artifacts/screens/07-trained.png`: other evidence
- `artifacts/screens/10-merge-form.png`: other evidence
- `artifacts/screens/11-merged.png`: other evidence
- `artifacts/screens/approve-1796041586805.png`: other evidence
- `artifacts/screens/approve-1796041606746.png`: other evidence
- `artifacts/screens/approve-1796041612025.png`: other evidence
- `artifacts/screens/fail-4-screen.png`: other evidence
- `artifacts/screens/fail-4.png`: other evidence
- `artifacts/screens/view-API.png`: other evidence
- `artifacts/screens/view-Activity.png`: other evidence
- `artifacts/screens/view-Chat.png`: other evidence
- `artifacts/screens/view-Collapse.png`: other evidence
- `artifacts/screens/view-Connections.png`: other evidence
- `artifacts/screens/view-Fourth-mode.png`: other evidence
- `artifacts/screens/view-Help.png`: other evidence
- `artifacts/screens/view-Home.png`: other evidence
- `artifacts/screens/view-Memory.png`: other evidence
- `artifacts/screens/view-Models.png`: other evidence
- `artifacts/screens/view-Research.png`: other evidence
- `artifacts/screens/view-Router.png`: other evidence
- `artifacts/screens/view-Runtime.png`: other evidence
- `artifacts/screens/view-Settings.png`: other evidence
- `artifacts/screens/view-Swarm-Graph.png`: other evidence
- `artifacts/screens/view-Tools.png`: other evidence
- `artifacts/screens/view-Workflows.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run6.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_123054Z_desktop-native_c020320-6`
