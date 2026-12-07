# 2026-12-07_073904Z_claude-ui_9e11457 — LC-64 chat: streamed text re-rendered at most once per frame, A/B

- **Date (UTC) / duration:** 2026-12-07T07:39:04Z / not recorded
- **Requested by / task or thread:** Find latency improvements (LC-64)
- **Commit / branch / PR:** 9e114576ea2157e2fe40d23a58596eea305712a3 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (bench test)
- **Machine:** cloud container

## What was tested and why

Streamed reply pieces each triggered a store notification and a Chat render. setStateDeferred updates the state at once but notifies views at most once per 16 ms. Measured before keeping it (owner rule).

## How it was run

tests/chat-render-bench.mjs --turns 50 --replies 5 --delta-ms 5|45 (new --delta-ms flag: demo bridge piece gap). new = this change, old = same tree with src/lib/store.ts and src/lib/chat.ts stashed; vite build per variant; 2 interleaved rounds; headless Chromium, 4 vCPU cloud box. Script /tmp/lc64_ab.sh (in command.txt).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Fast stream (5 ms per piece, several per frame): script 18.6/16.0 ms per reply new vs 24.1/26.5 old (about -30 %), layout 10.3/8.4 vs 14.7/15.9 (about -40 %); task time mixed (124/99 vs 108/121). Slow stream (45 ms, one piece per frame): unchanged within noise, as expected. Final text is identical (store updated synchronously; 340 UI tests pass).

passed 8, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Kept: less render work when pieces arrive faster than frames (fast local models), no change otherwise.

## How to reproduce

Check out commit `9e114576ea21` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lc64.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073904Z_claude-ui_9e11457`
