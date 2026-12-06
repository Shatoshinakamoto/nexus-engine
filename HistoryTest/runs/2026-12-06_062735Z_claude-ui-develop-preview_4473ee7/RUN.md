# 2026-12-06_062735Z_claude-ui-develop-preview_4473ee7 — Connections presets and Develop connector tools click-through

- **Date (UTC) / duration:** 2026-12-06T06:27:35Z / 18.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 4473ee7703803a6db9cc4dfa62e0f9c899873d73 / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Browser preview (mock bridge): Browse providers (Groq), Browse connectors (Claude defaults, Google disabled), add Notion as MCP connector, sign in, tool count, switch on in a Develop chat, remote demo model asks for a tool, result returned fenced and folded, follow-up answer

## How it was run

vite preview on 127.0.0.1:4173, Playwright script shoot.mjs (archived as artifact)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 18.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4473ee770380` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_062735Z_claude-ui-develop-preview_4473ee7`
