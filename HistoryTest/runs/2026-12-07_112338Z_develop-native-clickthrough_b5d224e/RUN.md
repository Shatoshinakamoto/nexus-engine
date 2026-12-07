# 2026-12-07_112338Z_develop-native-clickthrough_b5d224e — DEV-11 Develop real-window click-through (cloud, Linux WebKitGTK)

- **Date (UTC) / duration:** 2026-12-07T11:23:38Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b5d224e55384e7ef9686823b7e4f5dde84c11157 / not recorded
- **Area / components under test:** develop-native-clickthrough (e2e test)
- **Machine:** cloud container

## What was tested and why

New --develop mode of tauri-native-clickthrough.mjs (develop-checks.mjs) on the real Tauri app with the native runtime and Qwen2.5 0.5B Q4_K_M loaded directly: Develop chat, Quality hub attach/check/credits/docs, QAH-14 and DOC-10/12 window steps, Coordinator tab, Settings Backup offline code + QR + import, Connections + upstream compare + LAN offer, local connector (npx Everything, bubblewrap), read aloud, all views. Harness from the uncommitted tree on top of b5d224e5; rehearsal before the PC pass.

## How it was run

xvfb-run + dbus-run-session as an unprivileged user; throwaway unlocked gnome-keyring (cloud only); node tests/e2e/tauri-native-clickthrough.mjs --develop --model <qwen2.5-0.5b-instruct-q4_k_m.gguf>

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9 of 10 checks passed; reply 'Paris is the capital of France.'; imported workflow check passed; local scan 1 finding; upstream compare found the copied README; local connector listed 16 tools under bubblewrap.

passed 9, failed 1, skipped not counted.

## Failures and analysis

Read aloud: no speech backend installed in the cloud runtime (expected; needs Piper or VITS).

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `b5d224e55384` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/develop-checks.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ct6.tap`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_112338Z_develop-native-clickthrough_b5d224e`
