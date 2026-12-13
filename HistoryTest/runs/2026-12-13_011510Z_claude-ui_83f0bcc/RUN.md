# 2026-12-13_011510Z_claude-ui_83f0bcc — NTI-38 part 2: built UI smoke in Chromium incl. Develop @ palette and chat delete

- **Date (UTC) / duration:** 2026-12-13T01:15:10Z / 91.8 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 83f0bcc3b0c79a11249fbfd4c15e7e8797e75c02 / not recorded
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

tests/ui-smoke.mjs on the built UI (vite preview on 127.0.0.1, demo bridge, real CSP) in light and dark: every view, main flows, axe WCAG 2.2 A/AA, and the new Develop flow (palette lists the folder's files, Tab attaches, e-mail does not open it, /skill offered, deleting the open chat shows the empty state).

## How it was run

npm run build, then node tests/ui-smoke.mjs --out RESULTS.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 91.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm run -s build && node tests/ui-smoke.mjs --out /tmp/smoke

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_011510Z_claude-ui_83f0bcc`
