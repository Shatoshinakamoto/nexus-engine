# 2026-12-01_102451Z_desktop-e2e_aa089f2 — Real-window desktop click-through with the new screens (final cloud run)

- **Date (UTC) / duration:** 2026-12-01T10:24:51Z / 332.6 s
- **Requested by / task or thread:** thread Desktop parity part 2
- **Commit / branch / PR:** aa089f2207b227dfba9a977b7ecff9a83c3576ad / claude/project-thread-7r2735
- **Area / components under test:** desktop-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

NEXUS Desktop (Tauri, WebKitGTK under Xvfb) on the native runtime with Qwen2.5 0.5B Q8_0 (no Ollama): convert, chat, LoRA, merge, grow, .nxu verify/combine, plus the new Peer swarm, Big models (plan, run, fuse), Runtime GPU, sign/pack/unpack and Studio music (MusicGen small) and speech (Parler-TTS tiny), then every view.

## How it was run

As a non-root user: xvfb-run -a dbus-run-session node tests/[REDACTED:hostname]/tauri-native-clickthrough.mjs --model qwen2.5-0.5b-instruct-q8_0.gguf --lora smollm2-135m-lora-gsm8k/adapter_model.safetensors --lora-base smollm2-135m-base/model.safetensors --audio-models <folder>; models from scripts/real/fetch_models.py (pinned SHA-256).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (packages); exit code 0; duration 332.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aa089f2207b2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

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
- `artifacts/screens/approve-1796120715936.png`: other evidence
- `artifacts/screens/approve-1796120740954.png`: other evidence
- `artifacts/screens/approve-1796120777408.png`: other evidence
- `artifacts/screens/approve-1796120795989.png`: other evidence
- `artifacts/screens/approve-1796120819336.png`: other evidence
- `artifacts/screens/approve-1796120831387.png`: other evidence
- `artifacts/screens/approve-1796120837109.png`: other evidence
- `artifacts/screens/approve-1796120853135.png`: other evidence
- `artifacts/screens/approve-1796120855338.png`: other evidence
- `artifacts/screens/approve-1796120858751.png`: other evidence
- `artifacts/screens/approve-1796120871764.png`: other evidence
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
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_102451Z_desktop-e2e_aa089f2`
