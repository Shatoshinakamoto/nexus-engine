# 2026-11-30_123054Z_desktop-native_c020320 — Desktop native click-through run 1 (folder dialog stuck)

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

1 of 4 checks reached passed (app start); stopped by hand after check 4.

passed 1, failed 3, skipped not counted.

## Failures and analysis

Product fault: the GTK folder chooser opened in the empty Recent view, where a typed path became a search and Add stayed disabled. Fixed in dialog.rs (opens in HOME). Checks 3-4 failed only because nothing was converted.

## Verdict: fail

Product bug found and fixed in the same change.

## How to reproduce

cd claude-rust && xvfb-run -a -s '-screen 0 1440x1000x24' dbus-run-session -- node tests/e2e/tauri-native-clickthrough.mjs --model /abs/qwen2.5-0.5b-instruct-q8_0.gguf --app target/debug/claude-rust --services ../target/release

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_123054Z_desktop-native_c020320`
