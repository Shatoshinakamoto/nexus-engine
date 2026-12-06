# 2026-12-06_054122Z_claude-ui-develop-preview_af139a2 — Develop connectors click-through in the browser preview (DEV-25..28)

- **Date (UTC) / duration:** 2026-12-06T05:41:22Z / 14.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** af139a255cb9456c691bbbf594e97bfbaba36082 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Real UI with the mock bridge (vite preview, contacts nothing outside): Connections switch and two demo connections (OpenAI-compatible, SearXNG), link a GitHub repo on the project page (bad name refused), Connectors menu, Research turns web on, GitHub picker filter and add, remote model reply, folded attachments with fenced untrusted web text, Share page with no-script CSP.

## How it was run

npm run build; npx vite preview --host 127.0.0.1 --port 4173; node shoot.mjs (Playwright Chromium; script in artifacts/).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 14.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `af139a255cb9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_054122Z_claude-ui-develop-preview_af139a2`
