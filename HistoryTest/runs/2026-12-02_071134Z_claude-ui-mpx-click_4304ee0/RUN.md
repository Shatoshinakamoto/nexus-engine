# 2026-12-02_071134Z_claude-ui-mpx-click_4304ee0 — Desktop click-through of follow-ups and context updates (MPX-5), cloud

- **Date (UTC) / duration:** 2026-12-02T07:11:34Z / 271.4 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-5
- **Commit / branch / PR:** 4304ee038563a7e4548862999fd2fe20aa6f1317 / not recorded
- **Area / components under test:** claude-ui-mpx-click (e2e test)
- **Machine:** cloud container

## What was tested and why

The real built claude-ui in Chromium, driving the real desktop app core (claude-rust App via core/examples/headless_bridge.rs), the real nexus-proxy (11435) and the native nexus-runtime (11436) with Qwen 2.5 0.5B Instruct Q8_0 GGUF loaded directly. (a) Pick 'After this answer', queue 'Now reply with only the single word BANANA.' while a list streams; check the queued count, the follow-up event, one stream, the follow-up as its own turn and BANANA in the last turn. (b) Pick 'Add context, keep going' with 'Use semicolons instead of commas from now on.' mid-list; check the 'Context update:' turn and that the reply continued instead of starting over.

## How it was run

nexus-runtime serve --models-dir <scratch>/models --port 11436 (runtime config default_max_tokens=800); nexus-proxy --port 11435 --runtime-url http://127.0.0.1:11436 --db-path <scratch>/proxy.db; headless_bridge <fresh scratch data folder> 11500; npm run build in claude-ui; then the command below with --mpx-only. Model not committed.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 271.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `4304ee038563` and run the commands in `command.txt` in an environment like the one in `environment.md`.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_071134Z_claude-ui-mpx-click_4304ee0`
