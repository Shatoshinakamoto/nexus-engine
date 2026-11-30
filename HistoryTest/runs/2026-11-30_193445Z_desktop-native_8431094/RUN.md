# 2026-11-30_193445Z_desktop-native_8431094 — Desktop native click-through run 11 (7/8, combine job failed)

- **Date (UTC) / duration:** 2026-11-30T19:34:45Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8431094 / not recorded
- **Area / components under test:** desktop-native (e2e test)
- **Machine:** cloud container

## What was tested and why

Real-window click-through of NEXUS Desktop on the native NEXUS runtime with a real model (Qwen2.5 0.5B Instruct q8_0 GGUF). No Ollama, no llama.cpp, no mock upstream. Updates (.nxu) check: verify, inspect, combine three peers' updates from an inbox.

## How it was run

xvfb-run + dbus-run-session, WebKitWebDriver with TAURI_WEBVIEW_AUTOMATION, native dialogs answered with xdotool, ordinary test account. App: claude-rust debug build; services: release builds; peer updates from the test-only peer_updates example.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7 of 8 passed. Updates check: Verify against model -> Verified on the real trained update; Inspect answered; the confirmed Combine job ran and failed.

passed 7, failed 1, skipped not counted.

## Failures and analysis

Check 7: Combine job failed. Cause (traced in crates/nexus-runtime/src/aggregate.rs): for three updates of the real 0.5B model, each of the ~170 targets is below the per-target dense threshold (16 Mi numbers), so all took the dense path, and together they need about 1.07 G numbers, above the round cap (512 Mi): 'the round is larger than the element cap'. The command line had the same bug on any real model. Fixed in the next commit (factored path when expanding would pass the cap); re-run as run 12. The harness did not print the job's error; it does now.

## Verdict: fail

A real failure that found a real bug, kept as evidence.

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
- `artifacts/screens/approve-1796066921252.png`: other evidence
- `artifacts/screens/approve-1796066943873.png`: other evidence
- `artifacts/screens/approve-1796066982513.png`: other evidence
- `artifacts/screens/approve-1796067001501.png`: other evidence
- `artifacts/screens/approve-1796067022775.png`: other evidence
- `artifacts/screens/approve-1796067033987.png`: other evidence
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
- `logs/run11.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_193445Z_desktop-native_8431094`
