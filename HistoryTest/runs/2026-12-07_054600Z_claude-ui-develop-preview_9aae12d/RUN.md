# 2026-12-07_054600Z_claude-ui-develop-preview_9aae12d — Develop > Quality and app-wide hubs click-through in the browser preview (QAH-5..8)

- **Date (UTC) / duration:** 2026-12-07T05:46:00Z / 17.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9aae12d040104cc2160bb4c08291c67696a3c6da (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Quality tab replaces Checks/Credits/Docs tabs; attach; Now/Next for three kinds; Security tools and references; add, approve, run checks; Show beside; Docs embedded; AI review chat with prompt; Runtime and Tools hub strips; no page errors.

## How it was run

vite build + vite preview on 127.0.0.1:4173 (demo bridge), Playwright Chromium script shoot.mjs (artifact)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 17.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npx vite build && npx vite preview --port 4173 & node artifacts/shoot.mjs /tmp/out

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_054600Z_claude-ui-develop-preview_9aae12d`
