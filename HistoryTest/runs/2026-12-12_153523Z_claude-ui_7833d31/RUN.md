# 2026-12-12_153523Z_claude-ui_7833d31 — claude-ui suite with the Split, Files and Account pages

- **Date (UTC) / duration:** 2026-12-12T15:35:23Z / 15.8 s
- **Requested by / task or thread:** P2P-AI Network remaining pages thread
- **Commit / branch / PR:** 7833d317b233f2f6c5308100f2b0f54b8f43a48d / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Full claude-ui suite after the three pages and their bridge actions. 477 tests: 474 pass, 2 skipped, 1 fail (ui-port-gaps layoutPrefs expects 20 visible nav items, finds 21). The failure is a nav-count assertion from an earlier ARTEX panel commit; no nav file was changed by this work (git diff 9e75f44c..HEAD touches only the p2p pages, bridge types/mock and shared endpoints).

## How it was run

npm test in claude-ui (tsx + node:test).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 474, failed 1, skipped 2 (tests); exit code 1; duration 15.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

cd claude-ui && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_153523Z_claude-ui_7833d31`
