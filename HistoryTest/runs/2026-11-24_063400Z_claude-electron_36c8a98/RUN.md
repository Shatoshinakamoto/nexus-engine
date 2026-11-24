# 2026-11-24_063400Z_claude-electron_36c8a98 — Packaged Electron app check (fuses, app.asar, gateway from the asar, turned-off switches)

- **Date (UTC) / duration:** 2026-11-24T06:34:00Z / 0.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 5, packaging and release
- **Commit / branch / PR:** 36c8a98221f2e034ff618922a14139100e183adc / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (e2e test)
- **Machine:** cloud container

## What was tested and why

test/package-check.mjs on pkg-work/out/linux-unpacked from the run above: seven fuses, app.asar against build/manifest.json and nothing else, bundled services, a 12 s start with an owner-only data folder, the MCP gateway answering /health from inside app.asar, a positive control with the stock Electron binary, ELECTRON_RUN_AS_NODE, NODE_OPTIONS --require and --inspect without effect.

## How it was run

As an ordinary user: xvfb-run -a node test/package-check.mjs --app pkg-work/out/linux-unpacked --out <folder>.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 0.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cd claude-electron && xvfb-run -a node test/package-check.mjs --app pkg-work/out/linux-unpacked

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_063400Z_claude-electron_36c8a98`
