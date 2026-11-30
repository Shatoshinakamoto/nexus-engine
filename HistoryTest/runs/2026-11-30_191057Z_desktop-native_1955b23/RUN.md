# 2026-11-30_191057Z_desktop-native_1955b23 — Desktop native click-through run 8 (7/7, before the Grow layout tweak)

- **Date (UTC) / duration:** 2026-11-30T19:10:57Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1955b23 / not recorded
- **Area / components under test:** desktop-native (e2e test)
- **Machine:** cloud container

## What was tested and why

Real-window click-through of NEXUS Desktop (Tauri, Linux) on the native NEXUS runtime with a real model (Qwen2.5 0.5B Instruct q8_0 GGUF, 676 MB, from Hugging Face). No Ollama, no llama.cpp, no mock upstream. Adds the Grow check (owner request 2026-11-30: every model capability in the desktop).

## How it was run

xvfb-run + dbus-run-session, WebKitWebDriver with TAURI_WEBVIEW_AUTOMATION, native GTK dialogs and confirmations answered with xdotool, ordinary test account. App: claude-rust debug build; services: nexus-proxy and nexus-runtime release builds. Built from uncommitted changes on top of 1955b23 (the work later committed as 8c84868, minus a layout change of the Grow page).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7/7 passed, including Grow (scan, 26-layer depth grow, published) and the Passive training step.

passed 7, failed 0, skipped not counted.

## Failures and analysis

None. The Grow page's layer-range rows were stacked full width (cosmetic); fixed before 8c84868 and re-run as run 9.

## Verdict: pass

Passed, but superseded by run 9 at the committed code.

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
- `artifacts/screens/08-adapter-installed.png`: other evidence
- `artifacts/screens/09-chat-with-adapter.png`: other evidence
- `artifacts/screens/10-merge-form.png`: other evidence
- `artifacts/screens/11-merged.png`: other evidence
- `artifacts/screens/12-grow-form.png`: other evidence
- `artifacts/screens/13-grown.png`: other evidence
- `artifacts/screens/14-passive.png`: other evidence
- `artifacts/screens/approve-1796065485041.png`: other evidence
- `artifacts/screens/approve-1796065505649.png`: other evidence
- `artifacts/screens/approve-1796065539880.png`: other evidence
- `artifacts/screens/approve-1796065557740.png`: other evidence
- `artifacts/screens/approve-1796065576676.png`: other evidence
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
- `logs/run8.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_191057Z_desktop-native_1955b23`
