# 2026-12-07_065222Z_claude-ui-settings-preview_e787f55 — Settings › Backup export/share/import click-through (browser preview), 13 checks

- **Date (UTC) / duration:** 2026-12-07T06:52:22Z / 8.3 s
- **Requested by / task or thread:** thread: Add project settings export and share codes
- **Commit / branch / PR:** e787f55505b0b27efca830a039128f29ac2e7054 / not recorded
- **Area / components under test:** claude-ui-settings-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Export & share and Import cards: file + offline code, share code + revoke token, keys need a 12+ char passphrase, preview plan, apply; section switches show their names (bug found and fixed in this commit).

## How it was run

vite build + preview on 127.0.0.1:4173, demo bridge, Playwright shoot.mjs (artifact)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 8.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npx vite build && npm run preview; node artifacts/shoot.mjs /tmp/out

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065222Z_claude-ui-settings-preview_e787f55`
