# 2026-12-06_051803Z_claude-ui-develop-preview_c32c92e — Develop page click-through in the browser preview: theme, side panels, slash commands, Bypass, attachments

- **Date (UTC) / duration:** 2026-12-06T05:18:03Z / 15.6 s
- **Requested by / task or thread:** Develop tab Claude parity thread
- **Commit / branch / PR:** c32c92eea2b2d9c9efe0e68a22e8e6ccba6bed37 / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Clicks through the Claude-style Develop page against the mock bridge: dark theme and toggle, four side panels at once in Stack and Side by side, slash list and /mode, Bypass ask/on/countdown/stop, style, Think, file attachment, send and reply, thumbs, rename, export button, Ctrl+B, Ctrl+/, Ctrl+Shift+P; fails on any page error.

## How it was run

npm run build; vite preview on 127.0.0.1:4173; node shoot.mjs (Playwright Chromium, 1600x1000). Mock bridge: the native Bypass dialog is not shown in the preview; the shell side is covered by the claude-rust run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 15.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c32c92eea2b2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_051803Z_claude-ui-develop-preview_c32c92e`
