# 2026-12-02_071625Z_claude-ui-mpx-click_7e32dab — Desktop click-through of follow-ups and context updates (MPX-5), cloud, fresh data folder

- **Date (UTC) / duration:** 2026-12-02T07:16:25Z / 164.6 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-5
- **Commit / branch / PR:** 7e32dabd4eda48d3031e62bd19936a209c8f0a15 / not recorded
- **Area / components under test:** claude-ui-mpx-click (e2e test)
- **Machine:** cloud container

## What was tested and why

Same as 2026-12-02_071134Z_claude-ui-mpx-click_4304ee0 with a fresh desktop data folder and the follow-up turn check counted against what the chat showed before. Real built claude-ui in Chromium, real app core (headless_bridge), real nexus-proxy and native nexus-runtime with Qwen 2.5 0.5B Instruct Q8_0 GGUF. (a) 'After this answer' follow-up queued while a list streams. (b) 'Add context, keep going' mid-list.

## How it was run

nexus-runtime serve --models-dir <scratch>/models --port 11436 (default_max_tokens=800); nexus-proxy --port 11435 --runtime-url http://127.0.0.1:11436 --db-path <scratch>/proxy.db; headless_bridge <fresh scratch data folder> 11500; npm run build in claude-ui; then the command below with --mpx-only. Model not committed.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 164.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7e32dabd4eda` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/mpx-click/01-home.png`: other evidence
- `artifacts/mpx-click/02-chat.png`: other evidence
- `artifacts/mpx-click/07-follow-up-queued.png`: other evidence
- `artifacts/mpx-click/08-follow-up-done.png`: other evidence
- `artifacts/mpx-click/09-context-done.png`: other evidence
- `artifacts/mpx-click/checks.json`: other evidence
- `artifacts/mpx-click/events.json`: other evidence
- `artifacts/mpx-click/report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_071625Z_claude-ui-mpx-click_7e32dab`
