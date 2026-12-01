# 2026-12-01_102438Z_desktop-e2e_f03d9a0 — Real-window desktop click-through with the new screens (run 2 of the day, before the last test fixes)

- **Date (UTC) / duration:** 2026-12-01T10:24:38Z / not recorded
- **Requested by / task or thread:** thread Desktop parity part 2
- **Commit / branch / PR:** f03d9a0f5d2b83372d53af728d4ab72717e616ee (plus uncommitted changes) / claude/project-thread-7r2735
- **Area / components under test:** desktop-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

NEXUS Desktop (Tauri, WebKitGTK under Xvfb) on the native runtime with Qwen2.5 0.5B Q8_0: earlier checks plus Peer swarm, Big models, Runtime GPU, sign/pack/unpack and Studio music/speech.

## How it was run

xvfb-run dbus-run-session node tests/[REDACTED:hostname]/tauri-native-clickthrough.mjs with --lora, --lora-base, --audio-models, as a non-root user

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

12 passed, 2 failed. Earlier run 1 (not kept, output overwritten) had 10 passed, 4 failed and found two real UI bugs fixed in this change: Studio read output-record fields the runtime never sends; the GPU page offered software adapters that the parity check skips.

passed 12, failed 2, skipped not counted.

## Failures and analysis

6 Grow: refused because the cloud disk had 10.23 GiB free against the 10 GiB keep-free floor (environment; a 30 GB stale build cache was deleted afterwards). 11 pack/unpack: the test waited for a visible 'Pack result' label that the code block does not render as text; the pack itself works (checked over HTTP).

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `f03d9a0f5d2b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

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
- `artifacts/screens/31-studio-music.png`: other evidence
- `artifacts/screens/32-studio-speech.png`: other evidence
- `artifacts/screens/approve-1796120061136.png`: other evidence
- `artifacts/screens/approve-1796120083615.png`: other evidence
- `artifacts/screens/approve-1796120117964.png`: other evidence
- `artifacts/screens/approve-1796120133012.png`: other evidence
- `artifacts/screens/approve-1796120156121.png`: other evidence
- `artifacts/screens/approve-1796120164458.png`: other evidence
- `artifacts/screens/approve-1796120172415.png`: other evidence
- `artifacts/screens/approve-1796120185865.png`: other evidence
- `artifacts/screens/approve-1796120187895.png`: other evidence
- `artifacts/screens/approve-1796120191313.png`: other evidence
- `artifacts/screens/approve-1796120206085.png`: other evidence
- `artifacts/screens/fail-11-screen.png`: other evidence
- `artifacts/screens/fail-11.png`: other evidence
- `artifacts/screens/fail-6-screen.png`: other evidence
- `artifacts/screens/fail-6.png`: other evidence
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

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_102438Z_desktop-e2e_f03d9a0`
