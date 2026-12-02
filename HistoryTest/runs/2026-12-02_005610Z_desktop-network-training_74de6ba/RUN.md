# 2026-12-02_005610Z_desktop-network-training_74de6ba — NT-09 desktop UI smoke (Chromium, demo bridge)

- **Date (UTC) / duration:** 2026-12-02T00:56:10Z / 71.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 74de6baa / claude/project-thread-ys5ujq
- **Area / components under test:** desktop-network-training (e2e test)
- **Machine:** cloud container

## What was tested and why

Every view in light and dark themes in a real Chromium: console errors, page errors, CSP violations and axe-core accessibility findings, including the Swarm page with the new Network training card

## How it was run

npm run build, then node tests/ui-smoke.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 71.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `74de6baa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_005610Z_desktop-network-training_74de6ba`
