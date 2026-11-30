# 2026-11-30_200856Z_desktop-native_bd58fb6 — Desktop native click-through on the Windows PC: 8 of 8 pass

- **Date (UTC) / duration:** 2026-11-30T20:08:56Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bd58fb67c8d382fc5f35d36742ffd4c6d31e84bb / not recorded
- **Area / components under test:** desktop-native (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

The same real-window click-through as the cloud runs, on the owner's Windows PC (owner request 2026-11-30: click-throughs in the cloud AND on the PC's A: drive): real WebView2 window, native NEXUS runtime, real Qwen2.5 0.5B Instruct q8_0 GGUF; no Ollama, no llama.cpp.

## How it was run

Remote Control on the PC; detached worktree and all build outputs, work and output folders on A:. The harness drives WebView2 over CDP (debugging port for this run only) and answers native confirmations through UI Automation for the app's own process. Convert takes the model from the detected list (the Windows folder dialog is not driven).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

8/8 passed in 2 min 22 s: convert 17 s, chat 'Paris is the capital of France.', LoRA kept (1.0336 -> 0.0001) and answers 'Item 3 is blue.', Merge completed, Grow 0.63B -> 0.66B 26 layers, Updates: Combined 3 of 4 updates with the junk refused and 'Item 5 is blue.', 17 views without errors. Screenshots stay on the PC (A:\nexus-tests\ct-out); results were reported as text.

passed 8, failed 0, skipped not counted.

## Failures and analysis

None. Check 2's title used the Linux wording; renamed for Windows runs after this run.

## Verdict: pass

All checks passed on Windows with the same model as the cloud.

## How to reproduce

From claude-rust on Windows: node tests\e2e\tauri-native-clickthrough.mjs --model A:\...\qwen2.5-0.5b-instruct-q8_0.gguf --app <target-desktop>\debug\claude-rust.exe --services <target>\release --peer-tool <target>\release\examples\peer_updates.exe --work A:\nexus-tests\ct --out A:\nexus-tests\ct-out

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_200856Z_desktop-native_bd58fb6`
