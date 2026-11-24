# 2026-11-24_041625Z_claude-electron_2257ac1 — Electron shell build at the PR 4c commit

- **Date (UTC) / duration:** 2026-11-24T04:16:25Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (build test)
- **Machine:** cloud container

## What was tested and why

node scripts/build.mjs builds main.cjs and preload.cjs, copies the shared interface built above, runs ../scripts/build-gateway-bundle.mjs into build/gateway, and writes build/manifest.json with the SHA-256 of every file. The smoke test below runs this build.

## How it was run

node scripts/build.mjs in claude-electron (claude-ui/dist from the build run above; root dependencies from npm ci --ignore-scripts).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2257ac13401b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041625Z_claude-electron_2257ac1`
