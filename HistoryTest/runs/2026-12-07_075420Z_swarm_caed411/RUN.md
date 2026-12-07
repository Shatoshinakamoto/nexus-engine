# 2026-12-07_075420Z_swarm_caed411 — Cloud real-window click-through: split-generation form on the Peer swarm screen (SWM-11)

- **Date (UTC) / duration:** 2026-12-07T07:54:20Z / 0.0 s
- **Requested by / task or thread:** SWM-11 desktop click-through
- **Commit / branch / PR:** caed4114 / main
- **Area / components under test:** swarm (e2e test)
- **Machine:** cloud container

## What was tested and why

The Peer swarm screen in the real Tauri window on the native runtime: consent, turn on through the native confirmation, Known peers, and now the 'Run a model split across peers' form (present with the swarm on, button disabled when empty, a model path with a folder refused with a reason before anything is sent), kill switch; plus start and every-view checks.

## How it was run

Built claude-ui (vite), nexus-runtime + nexus-proxy (release), claude-rust (debug, custom-protocol) from this commit. Ran as a non-root user under Xvfb + dbus-run-session: node tests/e2e/tauri-native-clickthrough.mjs --model Qwen3-0.6B-Q8_0.gguf --only 'Peer swarm:'. The window run was made just before archiving; the recorded command prints its TAP log. A real split run is not clicked in the window (no second node in the cloud box; the route is covered by swarm_stage_lab).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 passed, 0 failed.

passed 3, failed 0, skipped 0; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && xvfb-run -a -s '-screen 0 1440x1000x24' dbus-run-session -- node tests/e2e/tauri-native-clickthrough.mjs --model <Qwen3-0.6B-Q8_0.gguf> --only 'Peer swarm:'

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/21b-swarm-split-form.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_075420Z_swarm_caed411`
