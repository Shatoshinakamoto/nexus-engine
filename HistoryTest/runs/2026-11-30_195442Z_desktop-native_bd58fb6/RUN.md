# 2026-11-30_195442Z_desktop-native_bd58fb6 — Desktop native click-through run 14: Linux regression of the platform-aware harness (8/8)

- **Date (UTC) / duration:** 2026-11-30T19:54:42Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bd58fb6 / not recorded
- **Area / components under test:** desktop-native (e2e test)
- **Machine:** cloud container

## What was tested and why

Real-window click-through of NEXUS Desktop on the native NEXUS runtime with the real Qwen2.5 0.5B Instruct q8_0 GGUF, after the harness learned to run on Windows (CDP + UI Automation). Checks that the Linux path is unchanged.

## How it was run

xvfb-run + dbus-run-session, WebKitWebDriver, GTK dialogs and confirmations answered with xdotool, ordinary test account; runtime from 5e96ea5 (same code as bd58fb6 for the runtime), harness from bd58fb6.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

8/8 passed: start, Convert via Browse folder, chat, LoRA + adapter, Merge, Grow, Updates (.nxu) incl. Combined 3 of 4 updates, all views.

passed 8, failed 0, skipped not counted.

## Failures and analysis

None.

## Verdict: pass

The Windows additions did not change the Linux run.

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
- `artifacts/screens/17-combined.png`: other evidence
- `artifacts/screens/18-chat-with-combined.png`: other evidence
- `artifacts/screens/approve-1796068337030.png`: other evidence
- `artifacts/screens/approve-1796068359667.png`: other evidence
- `artifacts/screens/approve-1796068392146.png`: other evidence
- `artifacts/screens/approve-1796068408823.png`: other evidence
- `artifacts/screens/approve-1796068428073.png`: other evidence
- `artifacts/screens/approve-1796068439265.png`: other evidence
- `artifacts/screens/approve-1796068445329.png`: other evidence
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
- `logs/run14.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_195442Z_desktop-native_bd58fb6`
