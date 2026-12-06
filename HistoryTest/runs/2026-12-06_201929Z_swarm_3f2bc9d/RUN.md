# 2026-12-06_201929Z_swarm_3f2bc9d — Cloud real-window click-through of the Peer swarm screen (SWM-10/SWM-13)

- **Date (UTC) / duration:** 2026-12-06T20:19:29Z / 0.0 s
- **Requested by / task or thread:** SWM-13 desktop click-through
- **Commit / branch / PR:** 3f2bc9d8100b2f3603244b42f21e22ef6ac8d77f / claude/project-thread-u4polm
- **Area / components under test:** swarm (e2e test)
- **Machine:** cloud container

## What was tested and why

SWM-13 dual verification, desktop half: the SWM-10 Peer swarm screen (opt-in consent, turn on through the native GTK confirmation, Known peers + Relay row, swarmPeers bridge answer without addresses, kill switch) in the real Tauri window on the native runtime; plus the start and every-view checks.

## How it was run

Built claude-ui (vite), nexus-runtime + nexus-proxy (release), claude-rust (debug, custom-protocol) from this commit. Ran as a non-root user under Xvfb + dbus-run-session: node tests/e2e/tauri-native-clickthrough.mjs --model Qwen3-0.6B-Q8_0.gguf --only 'Peer swarm:'. The window run was made just before archiving; the recorded command prints its TAP log. A first run with the same binaries also passed 3/3 but recorded the kill-switch detail from the wrong text match; the script fix is in this commit and this is the re-run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 passed, 0 failed. Swarm on after confirmation, 0 peers (none on the network in the cloud box), Swarm killed after the kill switch, settings saved enabled=false. All 21 main views open without page errors.

passed 3, failed 0, skipped 0; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && xvfb-run -a -s '-screen 0 1440x1000x24' dbus-run-session -- node tests/e2e/tauri-native-clickthrough.mjs --model /abs/model.gguf --only 'Peer swarm:'

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/20-swarm-off.png`: other evidence
- `artifacts/21-swarm-on.png`: other evidence
- `artifacts/22-swarm-killed.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201929Z_swarm_3f2bc9d`
