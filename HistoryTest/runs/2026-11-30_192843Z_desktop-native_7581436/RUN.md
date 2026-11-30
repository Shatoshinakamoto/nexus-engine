# 2026-11-30_192843Z_desktop-native_7581436 — Desktop native click-through run 10 (7/8, Combine button not found)

- **Date (UTC) / duration:** 2026-11-30T19:28:43Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7581436 / not recorded
- **Area / components under test:** desktop-native (e2e test)
- **Machine:** cloud container

## What was tested and why

Real-window click-through of NEXUS Desktop (Tauri, Linux) on the native NEXUS runtime with a real model (Qwen2.5 0.5B Instruct q8_0 GGUF, 676 MB, from Hugging Face). No Ollama, no llama.cpp, no mock upstream. Adds the Updates (.nxu) check: verify and inspect the trained update, combine three peers' updates from an inbox (owner request 2026-11-30: every model capability in the desktop).

## How it was run

xvfb-run + dbus-run-session, WebKitWebDriver with TAURI_WEBVIEW_AUTOMATION, native GTK dialogs and confirmations answered with xdotool, ordinary test account. App: claude-rust debug build; services: nexus-proxy and nexus-runtime release builds; peer updates from the test-only peer_updates example (three throwaway keys) plus a junk .nxu.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7 of 8 passed. Updates check: Verify against model answered Verified on the real trained update, Inspect answered; then the harness looked for a primary-styled Combine updates button and the page rendered it as a default button.

passed 7, failed 1, skipped not counted.

## Failures and analysis

Check 7: no element at the primary Combine updates button (the button had no primary class). Harness and page disagreed; the page now makes it the primary action (it is the step's main action, like Grow model). Cosmetic: the section heading touched the field hint and the Verified badge stretched full width; both fixed. Re-run as run 11.

## Verdict: fail

A real failure of the new check, kept as evidence.

## How to reproduce

cd claude-rust && xvfb-run -a -s '-screen 0 1440x1000x24' dbus-run-session -- node tests/e2e/tauri-native-clickthrough.mjs --model /abs/qwen2.5-0.5b-instruct-q8_0.gguf --app target/debug/claude-rust --services ../target/release --peer-tool ../target/release/examples/peer_updates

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
- `artifacts/screens/15-update-verified.png`: other evidence
- `artifacts/screens/16-combine-form.png`: other evidence
- `artifacts/screens/approve-1796066718656.png`: other evidence
- `artifacts/screens/approve-1796066739041.png`: other evidence
- `artifacts/screens/approve-1796066775479.png`: other evidence
- `artifacts/screens/approve-1796066792422.png`: other evidence
- `artifacts/screens/approve-1796066816871.png`: other evidence
- `artifacts/screens/fail-7-screen.png`: other evidence
- `artifacts/screens/fail-7.png`: other evidence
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
- `logs/driver.log`: log of the run
- `logs/run10.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_192843Z_desktop-native_7581436`
