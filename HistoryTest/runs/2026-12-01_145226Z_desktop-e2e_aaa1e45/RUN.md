# 2026-12-01_145226Z_desktop-e2e_aaa1e45 — Real-window desktop click-through with GPU safety (List GPUs runs nothing, Test GPUs confirmed)

- **Date (UTC) / duration:** 2026-12-01T14:52:26Z / not recorded
- **Requested by / task or thread:** thread Desktop parity part 2
- **Commit / branch / PR:** aaa1e45f91aa97e5989f2f352e7ec75d76d09791 / #417
- **Area / components under test:** desktop-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

All 14 checks on aa1e45 (GPU safety), including the GPU page: the adapter list must report no kernel run and Test GPUs must go through the native confirmation.

## How it was run

As a non-root user: xvfb-run -a dbus-run-session node tests/[REDACTED:hostname]/tauri-native-clickthrough.mjs --model qwen2.5-0.5b-instruct-q8_0.gguf --lora smollm2-135m-lora-gsm8k/adapter_model.safetensors --lora-base smollm2-135m-base/model.safetensors --audio-models <folder>

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

14 passed, 0 failed.

passed 14, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `aaa1e45f91aa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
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
- `artifacts/screens/20-swarm-off.png`: other evidence
- `artifacts/screens/21-swarm-on.png`: other evidence
- `artifacts/screens/22-swarm-killed.png`: other evidence
- `artifacts/screens/23-big-plan.png`: other evidence
- `artifacts/screens/24-big-run.png`: other evidence
- `artifacts/screens/25-big-fused.png`: other evidence
- `artifacts/screens/26-gpu-check.png`: other evidence
- `artifacts/screens/28-sign-form.png`: other evidence
- `artifacts/screens/29-signed.png`: other evidence
- `artifacts/screens/30-unpacked.png`: other evidence
- `artifacts/screens/31-studio-music.png`: other evidence
- `artifacts/screens/32-studio-speech.png`: other evidence
- `artifacts/screens/approve-1796136389753.png`: other evidence
- `artifacts/screens/approve-1796136416828.png`: other evidence
- `artifacts/screens/approve-1796136457397.png`: other evidence
- `artifacts/screens/approve-1796136476892.png`: other evidence
- `artifacts/screens/approve-1796136500288.png`: other evidence
- `artifacts/screens/approve-1796136512480.png`: other evidence
- `artifacts/screens/approve-1796136520843.png`: other evidence
- `artifacts/screens/approve-1796136536739.png`: other evidence
- `artifacts/screens/approve-1796136538974.png`: other evidence
- `artifacts/screens/approve-1796136542492.png`: other evidence
- `artifacts/screens/approve-1796136556241.png`: other evidence
- `artifacts/screens/approve-1796136558382.png`: other evidence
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
- `artifacts/screens/view-Studio.png`: other evidence
- `artifacts/screens/view-Swarm-Graph.png`: other evidence
- `artifacts/screens/view-Tools.png`: other evidence
- `artifacts/screens/view-Workflows.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tap.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_145226Z_desktop-e2e_aaa1e45`
