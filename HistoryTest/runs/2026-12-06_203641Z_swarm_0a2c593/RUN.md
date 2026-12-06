# 2026-12-06_203641Z_swarm_0a2c593 — Cloud click-through re-run after the kill-switch wait fix (SWM-13)

- **Date (UTC) / duration:** 2026-12-06T20:36:41Z / 0.0 s
- **Requested by / task or thread:** SWM-13 desktop click-through
- **Commit / branch / PR:** 0a2c5934967c688423965b5d35c8ce4b50cd4463 / main
- **Area / components under test:** swarm (e2e test)
- **Machine:** cloud container

## What was tested and why

The PC run 2026-12-06_203325Z recorded 'Swarm off' because the wait accepted either word before the badge settled on 'Swarm killed'. The check now waits for 'Swarm killed'. Re-run of the Peer swarm check in the real Tauri window on the native runtime.

## How it was run

Same binaries as 2026-12-06_201929Z (only the test script changed). Non-root user, Xvfb + dbus-run-session: node tests/e2e/tauri-native-clickthrough.mjs --model Qwen3-0.6B-Q8_0.gguf --only 'Peer swarm:'. Run just before archiving; the recorded command prints its TAP log.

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

cd claude-rust && xvfb-run -a -s '-screen 0 1440x1000x24' dbus-run-session -- node tests/e2e/tauri-native-clickthrough.mjs --model /abs/model.gguf --only 'Peer swarm:'

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/22-swarm-killed.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_203641Z_swarm_0a2c593`
