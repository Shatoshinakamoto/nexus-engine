# 2026-12-06_202400Z_claude-ui-develop-preview_e60be9e — Preview click-through: local connectors (DEV-36)

- **Date (UTC) / duration:** 2026-12-06T20:24:00Z / 10.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** e60be9e286a0dfd05db6d63be7ea66dcc3d4bdb8 / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Real UI build in the browser preview (mock bridge, starts no program): isolation note, Files preset with pinned version and shared folder, argument chips, save, Check tools, refusal of bash -c and LD_PRELOAD before any dialog, switching the local connector on in a Develop chat, no page errors.

## How it was run

npm run build; npx vite preview --host 127.0.0.1 --port 4173; node shoot.mjs <out> (Playwright Chromium)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 10.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e60be9e286a0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_202400Z_claude-ui-develop-preview_e60be9e`
