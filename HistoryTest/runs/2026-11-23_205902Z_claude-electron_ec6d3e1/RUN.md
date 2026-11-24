# 2026-11-23_205902Z_claude-electron_ec6d3e1 — Electron shell build at the hardening commit (same bytes as the build the smoke test ran)

- **Date (UTC) / duration:** 2026-11-23T20:59:02Z / 0.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** ec6d3e1fd6d4817c80d48acfa82da27dd1f0531a / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (build test)
- **Machine:** cloud container

## What was tested and why

node scripts/build.mjs with the hardened build script and bundle script. The output's manifest (SHA-256 of every file) is compared afterwards with the build at 1a29e77 (2026-11-23_204801Z_claude-electron_1a29e77), whose output the smoke test 2026-11-23_204801Z_claude-electron_1a29e77-2 ran; equal manifests mean that smoke run covers this build too (the comparison is in NOTES.md).

## How it was run

node scripts/build.mjs in claude-electron (claude-ui/dist unchanged; root dependencies from npm ci --ignore-scripts).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ec6d3e1fd6d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_205902Z_claude-electron_ec6d3e1`
