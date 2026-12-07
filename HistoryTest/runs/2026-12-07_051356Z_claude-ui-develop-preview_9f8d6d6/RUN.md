# 2026-12-07_051356Z_claude-ui-develop-preview_9f8d6d6 — Develop › Docs & summaries click-through in the browser preview (DOC-10/11)

- **Date (UTC) / duration:** 2026-12-07T05:13:56Z / 11.0 s
- **Requested by / task or thread:** DOC thread
- **Commit / branch / PR:** 9f8d6d6e1d0d4a773e51a8c43fba55e2c097501d / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Attach folder, summary, goals, task ids, findings, opt-in gate, set up layout, refresh index, refused option-looking revision, changelog draft, roadmap task onto the plan board, no page errors.

## How it was run

vite build + vite preview (demo bridge), Playwright chromium, script in artifacts/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 11.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npx vite build && npx vite preview --port 4173; node shoot.mjs OUTDIR

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run2/01-docs-summary.png`: result file
- `results/run2/02-docs-draft.png`: result file
- `results/run2/03-plan-with-roadmap-item.png`: result file
- `results/run2/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_051356Z_claude-ui-develop-preview_9f8d6d6`
