# 2026-11-23_231158Z_claude-electron_7ceaacf — Electron shell build with the setup wizard

- **Date (UTC) / duration:** 2026-11-23T23:11:58Z / 0.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (build test)
- **Machine:** cloud container

## What was tested and why

node scripts/build.mjs builds main.cjs and preload.cjs, copies the shared interface built above, runs ../scripts/build-gateway-bundle.mjs into build/gateway, and writes build/manifest.json with the SHA-256 of every file. The smoke test below runs this build.

## How it was run

node scripts/build.mjs in claude-electron (claude-ui/dist from the build run above; root dependencies from npm ci --ignore-scripts).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231158Z_claude-electron_7ceaacf`
