# 2026-12-22_174832Z_desktop_45dc2be — Desktop page in a real browser, with My community items (CSH-46, CSH-48)

- **Date (UTC) / duration:** 2026-12-22T17:48:32Z / 172.3 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 45dc2be56301bb512fa76e70b63453c99fa37cfb / main
- **Area / components under test:** desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

The built page in Chromium against the demo bridge, light and dark: every screen opens, no console error, no refused script or style (Content-Security-Policy), and axe-core finds no accessibility fault.

## How it was run

claude-ui/tests/ui-smoke.mjs with the Chromium of the machine; the preview server listens on loopback only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

One line per check in the log, with the counts at its end.

passed 333, failed 2, skipped 0 (tests); exit code 1; duration 172.3 s.

## Failures and analysis

The lines that begin with FAIL in the log.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

In claude-ui: npm run build, then npm run ui-smoke (docs/commands of the desktop).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/browser-check.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_174832Z_desktop_45dc2be`
