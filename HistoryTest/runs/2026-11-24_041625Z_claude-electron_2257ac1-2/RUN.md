# 2026-11-24_041625Z_claude-electron_2257ac1-2 — Electron smoke test at the PR 4c commit (23 checks)

- **Date (UTC) / duration:** 2026-11-24T04:16:25Z / 8.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (e2e test)
- **Machine:** cloud container

## What was tested and why

The headless Electron smoke test of the built app, unchanged in what it checks (the window, bridge, CSP, isolation, the proxy and the MCP gateway in a utility process, streamed chat, native approvals, payload caps, privacy switch, blocked navigation and permissions, owner-only data, the quit, and a second launch on a fresh data folder), run against the build with paged confirmations.

## How it was run

Run as an ordinary user (su claude): env -u NODE_OPTIONS xvfb-run -a node test/electron-smoke.mjs --out <folder> in claude-electron, after the build above. The gateway runs claude-ui/tests/support/mcp-echo-server.mjs with this Node.js.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (tests); exit code 0; duration 8.1 s.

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
- `results/nexus-smoke-out.KlFdbQ/claude-desktop.json`: result file
- `results/nexus-smoke-out.KlFdbQ/main-process.log`: result file
- `results/nexus-smoke-out.KlFdbQ/netlog-first-run.json`: result file
- `results/nexus-smoke-out.KlFdbQ/netlog.json`: result file
- `results/nexus-smoke-out.KlFdbQ/results.json`: result file
- `results/nexus-smoke-out.KlFdbQ/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041625Z_claude-electron_2257ac1-2`
