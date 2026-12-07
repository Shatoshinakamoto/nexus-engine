# 2026-12-07_083656Z_claude-ui_8115f24 — LC-66 content-visibility on finished chat messages, 200-turn A/B (kept); LC-65 Markdown cost (dropped)

- **Date (UTC) / duration:** 2026-12-07T08:36:56Z / not recorded
- **Requested by / task or thread:** Find latency improvements (LC-66, LC-65)
- **Commit / branch / PR:** 8115f2441d117221f27d54b1801c79920a1c7d86 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (bench test)
- **Machine:** cloud container

## What was tested and why

LC-66: does skipping layout/paint of off-screen finished messages cut main-thread work per streamed reply in a long chat? LC-65: is re-parsing the streaming message's Markdown every frame expensive enough to make incremental?

## How it was run

LC-66: tests/chat-render-bench.mjs --turns 200 --replies 5 --delta-ms 5, new = .msg:not(:last-child){content-visibility:auto; contain-intrinsic-size:auto 160px}, old = rule stashed; vite build per variant; 2 interleaved rounds; headless Chromium. LC-65: node micro-bench of parseBlocks + renderInline at 2k/8k/20k chars.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

LC-66: main-thread task time per reply 114.7/124.5 ms old vs 76.5/74.9 ms new (about -37 %), script 16.3/15.3 vs 14.4/13.1 ms, layout equal. LC-65: 0.57-1.18 ms per parse for 2-20 KB, at most one per frame since LC-64, so incremental parsing would save about 1 ms per frame. UI browser smoke after LC-66: 225 passed, 0 failed.

passed 3, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

LC-66 kept; LC-65 dropped (too small).

## How to reproduce

Check out commit `8115f2441d11` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lc65.log`: log of the run
- `logs/lc66.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_083656Z_claude-ui_8115f24`
